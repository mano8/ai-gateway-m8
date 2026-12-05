"""
A Vault KV v2 mount for the ``vault`` storage backend's tests (T24).

:class:`StubKv` extends the transit tests' :class:`StubVault` (token auth,
``lookup-self``, the request log) with the KV v2 endpoints the gateway uses,
mounted as the session's transport adapter so the real ``hvac`` and
``requests`` code runs:

* ``POST {mount}/data/<path>`` with ``options.cas = 0`` — and the documented
  policy's ``create`` without ``update``: a write to a path that exists is
  ``403`` (or ``400``, the check-and-set refusal, when ``update_granted``);
* ``GET {mount}/data/<path>``, ``GET|DELETE|LIST {mount}/metadata/<path>``;
* ``GET {mount}/config`` (``delete_version_after``).

Every path outside ``<prefix>/`` is ``403``, as the policy grants nothing
else. Failures are injected per call: an unreachable Vault, a write that
lands but whose answer is lost, a write that never lands, a failing read or
listing, a metadata delete that does nothing.
"""

from __future__ import annotations

import copy
import json
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import requests
import sqlalchemy as sa
from ai_sdk_m8.schemas.management import ScopeType
from pydantic import SecretStr

from ai_gateway.core import deps
from ai_gateway.core.keyfiles import KeyMaterial
from ai_gateway.credentials.fingerprints import FingerprintKeys
from ai_gateway.credentials.kv import WRITE_ATTEMPTS, VaultKvCredentialStore
from ai_gateway.credentials.store import CredentialIdentity, PreparedVersion
from ai_gateway.credentials.vault import VaultKv
from ai_gateway.db_models.credential_version import ai_credential_version
from ai_gateway.db_models.credentials import ai_credential
from test_vault_transit import StubVault, access
import factories
import pg_harness as pg


class StubKv(StubVault):
    """Just enough KV v2 on one mount, under one policy prefix."""

    def __init__(self, *, mount: str = "kv", prefix: str = "ai-gateway") -> None:
        super().__init__()
        self.mount = mount
        self.prefix = prefix
        #: Each path's data (one version: every path is written once).
        self.paths: dict[str, dict[str, Any]] = {}
        self.delete_version_after: object = "0s"
        self.update_granted = False
        #: Writes that land, then lose their answer (a connection reset).
        self.lose_answers = 0
        #: Writes that never reach Vault.
        self.drop_writes = 0
        #: Paths whose reads fail (``500``).
        self.failing_reads: set[str] = set()
        #: Listings fail (``500``).
        self.failing_lists = False
        #: Metadata deletes answer ``204`` but keep the path.
        self.deletes_ignored = False
        #: Metadata deletes fail (``500``).
        self.failing_deletes = False
        #: A listing's ``keys`` replaced by this value (a malformed answer).
        self.list_answer: object | None = None

    # --- what the tests read back ---------------------------------------------------

    def kv_calls(self, method: str | None = None, kind: str = "") -> list[str]:
        """The ``<kind>/<path>`` of every KV call (``method`` and ``kind`` filtered)."""
        base = f"/v1/{self.mount}/"
        return [
            call["path"][len(base) :]
            for call in self.calls
            if call["path"].startswith(base + kind)
            and (method is None or call["method"] == method)
        ]

    # --- the transport ----------------------------------------------------------------

    def send(
        self, request: requests.PreparedRequest, **kwargs: Any
    ) -> requests.Response:  # type: ignore[override]
        url = urlsplit(request.url or "")
        base = f"/v1/{self.mount}/"
        if not url.path.startswith(base):
            return super().send(request, **kwargs)
        method = request.method or "GET"
        query = parse_qs(url.query)
        if method == "GET" and query.get("list") == ["true"]:
            method = "LIST"
        body = _json(request)
        self.calls.append(
            {"method": method, "url": request.url, "path": url.path, "body": body}
        )
        if self.down:
            raise requests.ConnectionError("vault unreachable")
        if request.headers.get("X-Vault-Token") not in self.tokens:
            return self._answer(request, 403, {"errors": ["permission denied"]})
        rest = url.path[len(base) :]
        if rest == "config":
            if method != "GET":
                return _denied(request)
            config: dict[str, object] = {
                "max_versions": 0,
                "cas_required": False,
                "delete_version_after": self.delete_version_after,
            }
            return self._answer(request, 200, {"data": config})
        kind, _, path = rest.partition("/")
        if not (path == self.prefix or path.startswith(self.prefix + "/")):
            return _denied(request)
        if kind == "data":
            return self._data(request, method, path, body)
        if kind == "metadata":
            return self._metadata(request, method, path)
        return _denied(request)

    def _data(
        self,
        request: requests.PreparedRequest,
        method: str,
        path: str,
        body: dict[str, Any],
    ) -> requests.Response:
        if method == "GET":
            if path in self.failing_reads:
                return self._answer(request, 500, {"errors": ["internal error"]})
            if path not in self.paths:
                return self._answer(request, 404, {"errors": []})
            data = copy.deepcopy(self.paths[path])
            return self._answer(
                request, 200, {"data": {"data": data, "metadata": {"version": 1}}}
            )
        if method not in ("POST", "PUT"):
            return _denied(request)
        if self.drop_writes:
            self.drop_writes -= 1
            raise requests.ConnectionError("the write never reached Vault")
        if path in self.paths:
            if not self.update_granted:  # the policy grants "create" only
                return _denied(request)
            return self._answer(
                request,
                400,
                {
                    "errors": [
                        "check-and-set parameter did not match the current version"
                    ]
                },
            )
        if body.get("options", {}).get("cas") != 0:
            return self._answer(request, 400, {"errors": ["cas required"]})
        self.paths[path] = copy.deepcopy(body["data"])
        if self.lose_answers:
            self.lose_answers -= 1
            raise requests.ConnectionError("the answer was lost")
        return self._answer(request, 200, {"data": {"version": 1}})

    def _metadata(
        self, request: requests.PreparedRequest, method: str, path: str
    ) -> requests.Response:
        if method == "GET":
            if path not in self.paths:
                return self._answer(request, 404, {"errors": []})
            return self._answer(request, 200, {"data": {"current_version": 1}})
        if method == "DELETE":
            if self.failing_deletes:
                return self._answer(request, 500, {"errors": ["internal error"]})
            if not self.deletes_ignored:
                self.paths.pop(path, None)
            return self._answer(request, 204, None)
        if method == "LIST":
            if self.failing_lists:
                return self._answer(request, 500, {"errors": ["internal error"]})
            keys: object = self.children(path)
            if self.list_answer is not None:
                keys = self.list_answer
            if not keys:
                return self._answer(request, 404, {"errors": []})
            return self._answer(request, 200, {"data": {"keys": keys}})
        return _denied(request)

    def children(self, folder: str) -> list[str]:
        """The keys directly under ``folder``: leaves, and sub-folders ending in ``/``."""
        start = folder.rstrip("/") + "/"
        keys: set[str] = set()
        for path in self.paths:
            if path.startswith(start):
                head, slash, _ = path[len(start) :].partition("/")
                keys.add(head + slash)
        return sorted(keys)


# --- the store over the stub ------------------------------------------------------------

DEPLOYMENT_ID = "6f1c1a52-2b8e-4a0e-9a37-3f4b5c6d7e80"  # conftest's TEST_ENV
OTHER_DEPLOYMENT = "0d1e2f30-4152-4637-8899-aabbccddeeff"
FINGERPRINT_KEY = KeyMaterial(bytes(range(32)), Path("/run/secrets/fingerprint"))


def kv_store(
    stub: StubKv,
    *,
    fingerprints: FingerprintKeys | None = None,
    scheduler: bool = False,
    attempts: int = WRITE_ATTEMPTS,
) -> VaultKvCredentialStore:
    """The ``vault`` store over ``stub`` (no fingerprint key: the scheduler's)."""
    return VaultKvCredentialStore(
        deps.db_engine,
        VaultKv(access(stub, "token_file"), mount=stub.mount),
        None if scheduler else fingerprints or FingerprintKeys(FINGERPRINT_KEY),
        deployment_id=DEPLOYMENT_ID,
        path_prefix=stub.prefix,
        resolve_timeout_seconds=2,
        write_attempts=attempts,
    )


def vault_credential(
    scope_type: ScopeType = ScopeType.TENANT,
    *,
    provider_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None,
) -> CredentialIdentity:
    """The ``provisioning`` row the controller inserts before ``prepare``."""
    tenant = None if scope_type is ScopeType.GLOBAL else tenant_id or uuid.uuid4()
    owner = uuid.uuid4() if scope_type is ScopeType.USER else None
    credential_id = uuid.uuid4()
    with deps.db_engine.begin() as connection:
        if provider_id is None:
            provider_id = factories.provider(connection)
        connection.execute(
            sa.insert(ai_credential).values(
                id=credential_id,
                scope_type=scope_type.value,
                tenant_id=tenant,
                owner_user_id=owner,
                provider_id=provider_id,
                name="key",
                status="provisioning",
                secret_backend="vault",
            )
        )
    return CredentialIdentity(credential_id, provider_id, scope_type, tenant, owner)


def prepare(
    store: VaultKvCredentialStore, identity: CredentialIdentity, secret: str
) -> PreparedVersion:
    """Step 1, committed."""
    with deps.db_engine.begin() as connection:
        return store.prepare(connection, identity, SecretStr(secret))


def commit(store: VaultKvCredentialStore, prepared: PreparedVersion) -> object:
    """Step 3, committed; the stored version or ``None``."""
    with deps.db_engine.begin() as connection:
        return store.commit(connection, prepared)


def written(
    store: VaultKvCredentialStore, identity: CredentialIdentity, secret: str
) -> PreparedVersion:
    """All three steps: a committed, current version."""
    prepared = prepare(store, identity, secret)
    store.write(prepared, SecretStr(secret))
    assert commit(store, prepared) is not None
    return prepared


def versions(credential_id: uuid.UUID) -> dict[int, Any]:
    """Every version row of ``credential_id``, by number."""
    with deps.db_engine.connect() as connection:
        return {
            row["version"]: row
            for row in connection.execute(
                sa.select(ai_credential_version).where(
                    ai_credential_version.c.credential_id == credential_id
                )
            ).mappings()
        }


def credential_row(credential_id: uuid.UUID) -> Any:
    with deps.db_engine.connect() as connection:
        return (
            connection.execute(
                sa.select(ai_credential).where(ai_credential.c.id == credential_id)
            )
            .mappings()
            .one()
        )


def as_superuser(*statements: Any) -> None:
    """Run ``statements`` with every trigger off, as a restore would leave rows."""
    admin = pg.admin_engine(pg.DB_NAME)
    try:
        with admin.connect() as connection:
            connection.execute(sa.text("SET session_replication_role = replica"))
            for statement in statements:
                connection.execute(statement)
    finally:
        admin.dispose()


def age_versions(credential_id: uuid.UUID, seconds: int = 3600) -> None:
    """Every version of ``credential_id`` created ``seconds`` ago."""
    as_superuser(
        sa.update(ai_credential_version)
        .where(ai_credential_version.c.credential_id == credential_id)
        .values(created_at=sa.func.now() - timedelta(seconds=seconds))
    )


def _json(request: requests.PreparedRequest) -> dict[str, Any]:
    if not request.body:
        return {}
    raw = request.body.decode() if isinstance(request.body, bytes) else request.body
    loaded = json.loads(raw)
    return loaded if isinstance(loaded, dict) else {}


def _denied(request: requests.PreparedRequest) -> requests.Response:
    return StubVault._answer(request, 403, {"errors": ["permission denied"]})


__all__ = [
    "DEPLOYMENT_ID",
    "FINGERPRINT_KEY",
    "OTHER_DEPLOYMENT",
    "StubKv",
    "age_versions",
    "as_superuser",
    "commit",
    "credential_row",
    "kv_store",
    "prepare",
    "vault_credential",
    "versions",
    "written",
]
