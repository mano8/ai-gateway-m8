"""
``VaultKvCredentialStore``: provider secrets in Vault KV v2 (R-10, C-05, C-06, T24).

**One KV path per credential version**,
``<AI_VAULT_KV_PATH_PREFIX>/<deployment_id>/<credential_id>/v<version>`` — the
installation's namespace first, then the credential's UUID and the version
number, never a name or any user-supplied string — written **once** with
``cas = 0``. ``ai_db`` keeps ``secret_backend = vault``, the path and the
scope-bound fingerprint only; the database never holds the secret.

The path's payload carries ``{deployment_id, credential_id, version,
prepare_id, provider_id, scope_type, tenant_id, owner_user_id,
endpoint_fingerprint, secret}``. Every read verifies the identity fields
against this installation and the recorded row — the KV backend's stand-in
for the database envelope's AAD — so a payload copied or swapped between
paths answers ``credential_unavailable``. ``endpoint_fingerprint`` lets a
restore tell which provider an orphan path belongs to (D-43).

**Writes** follow C-06's prepare → write → commit protocol
(:class:`~ai_gateway.credentials.store.TwoPhaseCredentialStore`): the
controller runs :meth:`prepare` and :meth:`commit` in two separately committed
transactions with :meth:`write` between them. A lost write response is
retried; a ``cas`` refusal is resolved by reading the path back — the same
``prepare_id`` means written, any other is foreign material, never adopted.

**Deletion and rotation are logical in ``ai_db`` only**; no KV delete is
issued while anything still needs a version. Material destruction (the KV
``metadata`` delete of one version's path), prepare recovery and
reconciliation are the scheduler's
(:mod:`ai_gateway.credentials.kv_reconcile`). Boot and health read the mount
``config`` and refuse a set ``delete_version_after``.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import struct
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Final
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import CredentialStatus
from pydantic import SecretStr
from sqlalchemy import Connection, Engine, RowMapping

from fastapi_m8 import HealthCheckResult, HealthStatus

from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.registry import ai_provider

# Only this package may import the version table (TID251, ``ruff.toml`` here).
from ai_gateway.db_models.credential_version import ai_credential_version  # noqa: TID251

from .database import (
    BATCH,
    KeyCoverageError,
    duplicate_in_scope,
    identity_of,
    logical_delete,
)
from .fingerprints import FingerprintKeys
from .kek import KekError
from .store import (
    CredentialIdentity,
    ForeignMaterialError,
    KeyGenerations,
    PreparedVersion,
    ResolvedSecret,
    StoredVersion,
    WriteInFlightError,
    credential_unavailable,
    released,
)
from .vault import VaultKv

logger = logging.getLogger(__name__)

_C, _V, _P = ai_credential, ai_credential_version, ai_provider

#: The payload's schema marker.
PAYLOAD_SCHEMA: Final = "m8.ai.credential.v1"

#: The payload fields that must equal this installation and the recorded row.
IDENTITY_FIELDS: Final = (
    "deployment_id",
    "credential_id",
    "version",
    "prepare_id",
    "provider_id",
    "scope_type",
    "tenant_id",
    "owner_user_id",
)

#: Attempts of one KV write before the call gives up (lost responses).
WRITE_ATTEMPTS: Final = 3


class KvMountError(KeyCoverageError):
    """The KV mount cannot be used safely; the gateway refuses to start."""


def _framed(*fields: str | None) -> bytes:
    """Each field as UTF-8 preceded by its 4-byte big-endian length (NULL: 0)."""
    out = bytearray()
    for field in fields:
        data = b"" if field is None else field.encode("utf-8")
        out += struct.pack(">I", len(data)) + data
    return bytes(out)


def endpoint_fingerprint(provider: RowMapping | dict[str, Any]) -> str:
    """SHA-256 of the provider's frozen endpoint (C-05)."""
    return hashlib.sha256(
        _framed(
            provider["base_url"],
            provider["provider_type"],
            provider["auth_type"],
            provider["auth_header_name"],
        )
    ).hexdigest()


def _locked_for_write(connection: Connection, credential_id: UUID) -> RowMapping:
    """The credential row, locked; refused while one of its versions is prepared."""
    row = (
        connection.execute(
            sa.select(_C).where(_C.c.id == credential_id).with_for_update()
        )
        .mappings()
        .one()
    )
    in_flight = connection.execute(
        sa.select(_V.c.version).where(_V.c.credential_id == row["id"], _prepared())
    ).first()
    if in_flight is not None:
        raise WriteInFlightError("a write of this credential is still prepared")
    return row


def _provider_endpoint(connection: Connection, provider_id: UUID) -> str:
    """The :func:`endpoint_fingerprint` of the credential's provider row."""
    provider = (
        connection.execute(
            sa.select(
                _P.c.base_url,
                _P.c.provider_type,
                _P.c.auth_type,
                _P.c.auth_header_name,
            ).where(_P.c.id == provider_id)
        )
        .mappings()
        .one()
    )
    return endpoint_fingerprint(provider)


def _text(value: object) -> str | None:
    return None if value is None else str(value)


def _prepared() -> sa.ColumnElement[bool]:
    """A version whose write is in flight: neither committed nor aborted."""
    return sa.and_(_V.c.material_committed_at.is_(None), _V.c.aborted_at.is_(None))


def _live_kv_material() -> sa.ColumnElement[bool]:
    return sa.and_(
        _V.c.kv_path.is_not(None),
        _V.c.material_committed_at.is_not(None),
        _V.c.material_destroyed_at.is_(None),
        _V.c.material_lost_at.is_(None),
        _V.c.aborted_at.is_(None),
    )


class VaultKvCredentialStore:
    """One Vault KV v2 path per credential version."""

    backend = "vault"

    def __init__(
        self,
        engine: Engine,
        kv: VaultKv,
        fingerprint_keys: FingerprintKeys | None,
        *,
        deployment_id: str,
        path_prefix: str,
        resolve_timeout_seconds: float,
        write_attempts: int = WRITE_ATTEMPTS,
    ) -> None:
        self._engine = engine
        self.kv = kv
        self._fingerprints = fingerprint_keys
        self.deployment_id = deployment_id
        self._prefix = path_prefix.strip("/")
        self._timeout_ms = max(1, int(resolve_timeout_seconds * 1000))
        self._attempts = max(1, write_attempts)

    def __repr__(self) -> str:
        return f"VaultKvCredentialStore(kv={self.kv!r})"

    @property
    def _fp(self) -> FingerprintKeys:
        """The fingerprint keys; the scheduler run-mode holds none (D-42)."""
        if self._fingerprints is None:
            raise RuntimeError("this run-mode holds no fingerprint key: no writes")
        return self._fingerprints

    @property
    def kek_version(self) -> str | None:
        """The KV backend wraps nothing: no KEK generation."""
        return None

    @property
    def fingerprint_version(self) -> str:
        """The fingerprint-key generation new versions use."""
        return self._fp.active_version

    # --- paths ---------------------------------------------------------------

    @property
    def namespace(self) -> str:
        """``<prefix>/<deployment_id>``: the only subtree this installation touches."""
        return f"{self._prefix}/{self.deployment_id}"

    def path(self, credential_id: UUID, version: int) -> str:
        """The one KV path of a credential version (C-05)."""
        return f"{self.namespace}/{credential_id}/v{int(version)}"

    def payload(self, prepared: PreparedVersion, secret: SecretStr) -> dict[str, Any]:
        """What :meth:`write` stores at the version's path."""
        identity = prepared.credential
        return {
            "schema": PAYLOAD_SCHEMA,
            "deployment_id": self.deployment_id,
            "credential_id": str(identity.credential_id),
            "version": prepared.version,
            "prepare_id": prepared.prepare_id,
            "provider_id": str(identity.provider_id),
            "scope_type": identity.scope_type.value,
            "tenant_id": _text(identity.tenant_id),
            "owner_user_id": _text(identity.owner_user_id),
            "endpoint_fingerprint": prepared.endpoint_fingerprint,
            "secret": secret.get_secret_value(),
        }

    def expected(self, row: RowMapping | dict[str, Any]) -> dict[str, object]:
        """The identity fields a version row's payload must carry."""
        return {
            "deployment_id": self.deployment_id,
            "credential_id": str(row["credential_id"]),
            "version": int(row["version"]),
            "prepare_id": row["prepare_id"],
            "provider_id": str(row["provider_id"]),
            "scope_type": str(row["scope_type"]),
            "tenant_id": _text(row["tenant_id"]),
            "owner_user_id": _text(row["owner_user_id"]),
        }

    @staticmethod
    def matches(payload: dict[str, Any], expected: dict[str, object]) -> bool:
        """Whether ``payload`` carries exactly the ``expected`` identity."""
        return all(payload.get(name) == expected[name] for name in IDENTITY_FIELDS)

    # --- step 1: prepare ----------------------------------------------------

    def prepare(
        self, connection: Connection, credential: CredentialIdentity, secret: SecretStr
    ) -> PreparedVersion:
        """
        Lock the credential row, refuse a second write in flight, allocate
        ``next_version`` (advancing it, never back) and insert that version
        prepared: no material committed, a fresh 128-bit ``prepare_id`` and
        ``base_version`` = the current pointer. The caller commits.
        """
        row = _locked_for_write(connection, credential.credential_id)
        identity = identity_of(row)
        version = int(row["next_version"])
        connection.execute(
            sa.update(_C).where(_C.c.id == row["id"]).values(next_version=version + 1)
        )
        fingerprint = self._fp.compute(identity, secret.get_secret_value().encode())
        prepared = PreparedVersion(
            credential=identity,
            version=version,
            prepare_id=secrets.token_hex(16),
            base_version=row["current_version"],
            kv_path=self.path(identity.credential_id, version),
            endpoint_fingerprint=_provider_endpoint(connection, row["provider_id"]),
            fingerprint=fingerprint,
            fingerprint_key_version=self._fp.active_version,
        )
        connection.execute(
            sa.insert(_V).values(
                credential_id=row["id"],
                version=version,
                kv_path=prepared.kv_path,
                fingerprint=fingerprint,
                fingerprint_key_version=prepared.fingerprint_key_version,
                prepare_id=prepared.prepare_id,
                base_version=prepared.base_version,
                material_committed_at=None,
            )
        )
        return prepared

    # --- step 2: write ------------------------------------------------------

    def _own(self, found: dict[str, Any], prepared: PreparedVersion) -> bool:
        return (
            found.get("prepare_id") == prepared.prepare_id
            and found.get("deployment_id") == self.deployment_id
            and found.get("credential_id") == str(prepared.credential.credential_id)
            and found.get("version") == prepared.version
        )

    def write(self, prepared: PreparedVersion, secret: SecretStr) -> None:
        """
        The create-only write of the version's path.

        Whatever stops a write — a ``cas`` refusal, a lost response, the
        policy's refusal to update a path that exists — is resolved by reading
        the path back: our ``prepare_id`` there means written (an earlier
        attempt landed); another payload is :class:`ForeignMaterialError`;
        nothing there is retried. Exhausted attempts are
        ``credential_unavailable``; the prepared version is then the
        scheduler's to roll back.
        """
        payload = self.payload(prepared, secret)
        for _attempt in range(self._attempts):
            try:
                if self.kv.create(prepared.kv_path, payload):
                    return
            except KekError:
                pass
            try:
                found = self.kv.read(prepared.kv_path)
            except KekError:
                continue
            if found is None:
                continue
            if self._own(found, prepared):
                return
            raise ForeignMaterialError("the version's path holds foreign material")
        # Logs the credential's id and version number, never the secret; the
        # rule matches the word "credential" in the event name.
        logger.warning(  # nosemgrep
            "credential.kv_write_failed credential_id=%s version=%s",
            prepared.credential.credential_id,
            prepared.version,
        )
        raise credential_unavailable()

    # --- step 3: commit -----------------------------------------------------

    def commit(
        self, connection: Connection, prepared: PreparedVersion
    ) -> StoredVersion | None:
        """
        Commit the material and move the pointer, only if the version is still
        prepared under this ``prepare_id`` and the pointer still names its
        ``base_version`` (or the credential is still ``provisioning``); a new
        credential becomes ``active``. ``None`` when overtaken (rolled back by
        the scheduler, or the pointer moved).
        """
        credential_id = prepared.credential.credential_id
        row = (
            connection.execute(
                sa.select(_C).where(_C.c.id == credential_id).with_for_update()
            )
            .mappings()
            .one()
        )
        provisioning = row["status"] == CredentialStatus.PROVISIONING.value
        if row["current_version"] != prepared.base_version or (
            prepared.base_version is None and not provisioning
        ):
            return None
        committed = connection.execute(
            sa.update(_V)
            .where(
                _V.c.credential_id == credential_id,
                _V.c.version == prepared.version,
                _V.c.prepare_id == prepared.prepare_id,
                _prepared(),
            )
            .values(material_committed_at=sa.func.now())
            .returning(_V.c.version)
        ).first()
        if committed is None:
            return None
        pointer: dict[str, object] = {
            "current_version": prepared.version,
            "updated_at": sa.func.now(),
        }
        if provisioning:
            pointer["status"] = CredentialStatus.ACTIVE.value
        connection.execute(
            sa.update(_C).where(_C.c.id == credential_id).values(**pointer)
        )
        return StoredVersion(
            prepared.version, prepared.fingerprint, prepared.fingerprint_key_version
        )

    def abort(self, connection: Connection, prepared: PreparedVersion) -> None:
        """Burn a still-prepared version; its row stays as an aborted tombstone."""
        connection.execute(
            sa.update(_V)
            .where(
                _V.c.credential_id == prepared.credential.credential_id,
                _V.c.version == prepared.version,
                _V.c.prepare_id == prepared.prepare_id,
                _prepared(),
            )
            .values(aborted_at=sa.func.now())
        )

    def store(
        self, connection: Connection, credential: CredentialIdentity, secret: SecretStr
    ) -> StoredVersion:
        """Refused: a KV write cannot sit inside the caller's one transaction."""
        raise TypeError("the vault backend writes in three steps (C-06)")

    replace = store

    # --- fingerprints, deletion, destruction ---------------------------------

    def fingerprints(
        self, credential: CredentialIdentity, secret: SecretStr
    ) -> dict[str, str]:
        """``secret``'s fingerprint in the scope, per configured generation."""
        return self._fp.all(credential, secret.get_secret_value().encode("utf-8"))

    def duplicate_in_scope(
        self, connection: Connection, credential: CredentialIdentity, secret: SecretStr
    ) -> bool:
        """Whether another live credential of the scope holds ``secret`` now."""
        return duplicate_in_scope(
            connection, credential, self.fingerprints(credential, secret)
        )

    def delete(self, connection: Connection, credential_id: UUID) -> None:
        """Logical deletion in ``ai_db`` only; no KV delete is issued (D-43)."""
        logical_delete(connection, credential_id)

    def destroy(
        self, connection: Connection, credential_id: UUID, version: int
    ) -> None:
        """
        Mark one version destroyed; the schema refuses it while it is needed.

        The path's ``metadata`` delete follows the commit
        (:meth:`purge`); a path that outlives a destroyed row is deleted by
        reconciliation.
        """
        connection.execute(
            sa.update(_V)
            .where(
                _V.c.credential_id == credential_id,
                _V.c.version == version,
                _V.c.material_destroyed_at.is_(None),
            )
            .values(
                fingerprint=None,
                fingerprint_key_version=None,
                material_destroyed_at=sa.func.now(),
            )
        )

    def purge(self, path: str) -> bool:
        """The ``metadata`` delete of ``path``; ``True`` once a read finds none."""
        if not path.startswith(self.namespace + "/"):
            raise ValueError("a path outside this installation's namespace")
        try:
            return self.kv.destroy(path)
        except KekError:
            return False

    # --- resolution -----------------------------------------------------------

    def _locate(
        self, credential_id: UUID, version: int, *, execution: bool
    ) -> RowMapping:
        statement = (
            sa.select(
                _V.c.credential_id,
                _V.c.version,
                _V.c.prepare_id,
                _V.c.kv_path,
                _C.c.provider_id,
                _C.c.scope_type,
                _C.c.tenant_id,
                _C.c.owner_user_id,
            )
            .join(_C, _C.c.id == _V.c.credential_id)
            .where(
                _V.c.credential_id == credential_id,
                _V.c.version == version,
                _live_kv_material(),
            )
        )
        if execution:
            statement = statement.where(
                _C.c.status == CredentialStatus.ACTIVE.value,
                _C.c.current_version == version,
            )
        with self._engine.begin() as connection:
            connection.execute(
                sa.select(
                    sa.func.set_config("statement_timeout", str(self._timeout_ms), True)
                )
            )
            row = connection.execute(statement).mappings().first()
        if row is None:
            raise LookupError("no resolvable version")
        return row

    def _read_secret(self, row: RowMapping) -> bytearray:
        payload = self.kv.read(row["kv_path"])
        if payload is None:
            raise LookupError("the version's path is absent")
        if not self.matches(payload, self.expected(row)):
            raise ValueError("the payload's identity does not match the row")
        secret = payload.get("secret")
        if not isinstance(secret, str) or not secret:
            raise ValueError("the payload carries no secret")
        return bytearray(secret.encode("utf-8"))

    @contextmanager
    def _resolve(
        self, credential_id: UUID, version: int, *, execution: bool
    ) -> Iterator[ResolvedSecret]:
        try:
            row = self._locate(credential_id, version, execution=execution)
            plaintext = self._read_secret(row)
        except (sa.exc.SQLAlchemyError, KekError, LookupError, ValueError) as exc:
            # Logs the exception's type name and a flag, never key material;
            # the rule matches the word "credential" in the event name.
            logger.warning(  # nosemgrep
                "credential.resolution_refused reason=%s execution=%s",
                type(exc).__name__,
                execution,
            )
            raise credential_unavailable() from None
        with released(ResolvedSecret(plaintext)) as secret:
            plaintext[:] = bytes(len(plaintext))
            yield secret

    def resolve_for_execution(
        self, credential_id: UUID, version: int
    ) -> AbstractContextManager[ResolvedSecret]:
        """The recorded, current version of an active credential."""
        return self._resolve(credential_id, version, execution=True)

    def resolve_for_cleanup(
        self, credential_id: UUID, version: int
    ) -> AbstractContextManager[ResolvedSecret]:
        """Any version whose material still exists (D-43 cleanup only)."""
        return self._resolve(credential_id, version, execution=False)

    # --- key rotation (D-23) --------------------------------------------------

    def rewrap(self, connection: Connection) -> int:
        """Nothing to re-wrap: the KV backend holds no envelope."""
        return 0

    def refingerprint(self, connection: Connection) -> int:
        """Recompute every fingerprint under an older key from the KV material."""
        count = 0
        while rows := list(
            connection.execute(
                sa.select(
                    _V.c.credential_id,
                    _V.c.version,
                    _V.c.prepare_id,
                    _V.c.kv_path,
                    _C.c.provider_id,
                    _C.c.scope_type,
                    _C.c.tenant_id,
                    _C.c.owner_user_id,
                )
                .join(_C, _C.c.id == _V.c.credential_id)
                .where(
                    _live_kv_material(),
                    _V.c.fingerprint_key_version.is_not(None),
                    _V.c.fingerprint_key_version != self._fp.active_version,
                )
                .order_by(_V.c.credential_id, _V.c.version)
                .limit(BATCH)
                .with_for_update(of=_V)
            ).mappings()
        ):
            for row in rows:
                plaintext = self._read_secret(row)
                try:
                    fingerprint = self._fp.compute(identity_of(row), bytes(plaintext))
                finally:
                    plaintext[:] = bytes(len(plaintext))
                connection.execute(
                    sa.update(_V)
                    .where(
                        _V.c.credential_id == row["credential_id"],
                        _V.c.version == row["version"],
                    )
                    .values(
                        fingerprint=fingerprint,
                        fingerprint_key_version=self._fp.active_version,
                    )
                )
            count += len(rows)
        return count

    def generations(self, connection: Connection) -> KeyGenerations:
        """No KEK generation; rows per fingerprint-key generation, lost ones aside."""
        rows = connection.execute(
            sa.select(_V.c.fingerprint_key_version, sa.func.count())
            .where(
                _V.c.kv_path.is_not(None),
                _V.c.material_lost_at.is_(None),
                _V.c.fingerprint_key_version.is_not(None),
            )
            .group_by(_V.c.fingerprint_key_version)
        )
        return KeyGenerations({}, {str(v): int(n) for v, n in rows})

    def check_coverage(self, connection: Connection) -> None:
        """Refuse to start on a missing fingerprint generation or an unsafe mount."""
        if self._fingerprints is not None:
            held = self.generations(connection).fingerprint
            missing = sorted(set(held) - self._fingerprints.generations())
            if missing:
                raise KeyCoverageError(
                    "stored credential versions need fingerprint generations this "
                    f"replica does not hold: {missing}"
                )
        try:
            self.kv.check_mount()
        except KekError as exc:
            raise KvMountError(str(exc)) from None

    async def health(self) -> HealthCheckResult:
        """``lookup-self`` and the mount ``config`` check."""
        try:
            self.kv.probe()
        except KekError as exc:
            return HealthCheckResult(
                name="credential_store",
                status=HealthStatus.FAIL,
                error=type(exc).__name__,
            )
        return HealthCheckResult(
            name="credential_store",
            status=HealthStatus.OK,
            meta={"backend": self.backend, "kv_mount": self.kv.mount},
        )


__all__ = [
    "IDENTITY_FIELDS",
    "PAYLOAD_SCHEMA",
    "KvMountError",
    "VaultKvCredentialStore",
    "endpoint_fingerprint",
]
