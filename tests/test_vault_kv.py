"""
The ``vault`` storage backend: :class:`VaultKvCredentialStore` (T24, C-05, C-06).

One Vault KV v2 path per credential version, written once with ``cas = 0``
through prepare → write → commit; the database keeps the path and the
fingerprint only; every read checks the payload's identity against this
installation and the recorded row. The Vault side is :class:`StubKv`, so
the real ``hvac`` and ``requests`` code runs under the documented policy
(``create`` and ``read`` on data, no ``update``).
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from contextlib import AbstractContextManager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from ai_sdk_m8.schemas import AiErrorCode
from ai_sdk_m8.schemas.management import ScopeType
from pydantic import SecretStr

from ai_gateway.core import deps
from ai_gateway.core.errors import GatewayError
from ai_gateway.core.keyfiles import KeyMaterial
from ai_gateway.credentials.database import KeyCoverageError
from ai_gateway.credentials.factory import (
    UnsupportedBackendError,
    build_credential_store,
)
from ai_gateway.credentials.fingerprints import FingerprintKeys
from ai_gateway.credentials.kek import KekError
from ai_gateway.credentials.kv import (
    IDENTITY_FIELDS,
    PAYLOAD_SCHEMA,
    KvMountError,
    VaultKvCredentialStore,
    endpoint_fingerprint,
)
from ai_gateway.credentials.kv_reconcile import KvReconciler
from ai_gateway.credentials.store import (
    ForeignMaterialError,
    ResolvedSecret,
    TwoPhaseCredentialStore,
    WriteInFlightError,
)
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.registry import ai_provider
from fastapi_m8 import HealthStatus
from kv_stub import (
    DEPLOYMENT_ID,
    FINGERPRINT_KEY,
    StubKv,
    as_superuser,
    commit,
    credential_row,
    kv_store,
    prepare,
    vault_credential,
    versions,
    written,
)
from test_vault_transit import ADDR, STATIC_TOKEN
import factories
import pg_harness as pg

pytestmark = pytest.mark.usefixtures("clean_db")

SECRET = "sk-kv-canary-" + "Zq7" * 12
OTHER = "sk-kv-other-" + "Wd3" * 12


@pytest.fixture
def stub() -> StubKv:
    return StubKv()


@pytest.fixture
def store(stub: StubKv) -> VaultKvCredentialStore:
    return kv_store(stub)


def unavailable(context: AbstractContextManager[ResolvedSecret]) -> None:
    with pytest.raises(GatewayError) as refused:
        with context:
            pass  # pragma: no cover - the context refuses on entry
    assert refused.value.code is AiErrorCode.CREDENTIAL_UNAVAILABLE


def reveal(context: AbstractContextManager[ResolvedSecret]) -> str:
    with context as secret:
        return secret.reveal()


def writes(stub: StubKv) -> list[str]:
    """Every data write the store sent, by path."""
    return [
        path for method in ("POST", "PUT") for path in stub.kv_calls(method, "data/")
    ]


def provider_row(provider_id: uuid.UUID) -> Any:
    with deps.db_engine.connect() as c:
        return (
            c.execute(sa.select(ai_provider).where(ai_provider.c.id == provider_id))
            .mappings()
            .one()
        )


# --- the path, the payload and the database row ------------------------------------------


def test_a_version_is_written_once_at_its_own_path(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    path = f"ai-gateway/{DEPLOYMENT_ID}/{identity.credential_id}/v1"
    assert prepared.kv_path == path == store.path(identity.credential_id, 1)
    assert store.namespace == f"ai-gateway/{DEPLOYMENT_ID}"
    assert stub.paths[path] == {
        "schema": PAYLOAD_SCHEMA,
        "deployment_id": DEPLOYMENT_ID,
        "credential_id": str(identity.credential_id),
        "version": 1,
        "prepare_id": prepared.prepare_id,
        "provider_id": str(identity.provider_id),
        "scope_type": "tenant",
        "tenant_id": str(identity.tenant_id),
        "owner_user_id": None,
        "endpoint_fingerprint": endpoint_fingerprint(
            provider_row(identity.provider_id)
        ),
        "secret": SECRET,
    }
    (write,) = [c for c in stub.calls if c["method"] in ("POST", "PUT")]
    assert write["body"]["options"] == {"cas": 0}
    row = versions(identity.credential_id)[1]
    assert row["kv_path"] == path and row["prepare_id"] == prepared.prepare_id
    assert row["ciphertext"] is None and row["wrapped_dek"] is None
    assert row["material_committed_at"] is not None and row["base_version"] is None
    credential = credential_row(identity.credential_id)
    assert (credential["status"], credential["current_version"]) == ("active", 1)
    assert credential["next_version"] == 2
    assert reveal(store.resolve_for_execution(identity.credential_id, 1)) == SECRET
    assert isinstance(store, TwoPhaseCredentialStore)
    assert (store.backend, store.kek_version) == ("vault", None)
    assert store.fingerprint_version == FingerprintKeys(FINGERPRINT_KEY).active_version


def test_the_database_holds_locators_only(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential(ScopeType.USER)
    written(store, identity, SECRET)
    written(store, identity, OTHER)
    admin = pg.admin_engine(pg.DB_NAME)
    try:
        with admin.connect() as c:
            tables = list(
                c.execute(
                    sa.text(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                    )
                ).scalars()
            )
            quote = c.dialect.identifier_preparer.quote
            dump = "\n".join(
                text
                for table in tables
                for text in c.execute(
                    sa.text(f"SELECT row_to_json(t)::text FROM {quote(table)} t")
                ).scalars()
            )
    finally:
        admin.dispose()
    assert f"{identity.credential_id}/v2" in dump  # the locator is there
    for secret in (SECRET, OTHER):
        assert secret not in dump and secret[:-4] not in dump
    assert {p for p in stub.paths} == {
        store.path(identity.credential_id, 1),
        store.path(identity.credential_id, 2),
    }


# --- resolution ------------------------------------------------------------------------------


def test_resolution_follows_the_c06_rules(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    written(store, identity, OTHER)
    cid = identity.credential_id
    assert reveal(store.resolve_for_execution(cid, 2)) == OTHER
    unavailable(store.resolve_for_execution(cid, 1))  # retired: cleanup only
    assert reveal(store.resolve_for_cleanup(cid, 1)) == SECRET
    with deps.db_engine.begin() as c:
        store.delete(c, cid)
    assert credential_row(cid)["status"] == "deleted"
    unavailable(store.resolve_for_execution(cid, 2))
    assert reveal(store.resolve_for_cleanup(cid, 2)) == OTHER
    unavailable(store.resolve_for_cleanup(cid, 3))
    unavailable(store.resolve_for_cleanup(uuid.uuid4(), 1))


def test_a_swapped_payload_is_unavailable(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    one = written(store, identity, SECRET)
    two = written(store, identity, OTHER)
    stub.paths[one.kv_path], stub.paths[two.kv_path] = (
        stub.paths[two.kv_path],
        stub.paths[one.kv_path],
    )
    unavailable(store.resolve_for_cleanup(identity.credential_id, 1))
    unavailable(store.resolve_for_execution(identity.credential_id, 2))


@pytest.mark.parametrize(
    ("field", "value"),
    [(name, "forged") for name in IDENTITY_FIELDS]
    + [("secret", ""), ("secret", None), ("secret", 42)],
)
def test_a_payload_that_does_not_match_its_row_is_unavailable(
    stub: StubKv, store: VaultKvCredentialStore, field: str, value: object
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    stub.paths[prepared.kv_path][field] = value
    unavailable(store.resolve_for_execution(identity.credential_id, 1))


def test_an_absent_path_or_an_unreachable_vault_is_unavailable(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    stub.down = True
    unavailable(store.resolve_for_execution(identity.credential_id, 1))
    stub.down = False
    del stub.paths[prepared.kv_path]
    with caplog.at_level(logging.WARNING):
        unavailable(store.resolve_for_execution(identity.credential_id, 1))
    assert "reason=LookupError" in caplog.text and SECRET not in caplog.text


# --- step 2: the create-only write --------------------------------------------------------


def test_a_write_retried_after_a_lost_answer_is_idempotent(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    stub.lose_answers = 1
    store.write(prepared, SecretStr(SECRET))  # the answer is lost; the read-back
    store.write(prepared, SecretStr(SECRET))  # a caller's retry: 403, read-back
    assert writes(stub) == [f"data/{prepared.kv_path}"] * 3  # one + two 403s
    assert list(stub.paths) == [prepared.kv_path]
    assert commit(store, prepared) is not None
    assert reveal(store.resolve_for_execution(identity.credential_id, 1)) == SECRET


def test_a_write_that_never_landed_is_written_again(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    stub.drop_writes = 1
    store.write(prepared, SecretStr(SECRET))
    assert stub.paths[prepared.kv_path]["prepare_id"] == prepared.prepare_id


def test_a_write_that_keeps_failing_is_unavailable_and_stays_prepared(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    stub.drop_writes = 2
    stub.failing_reads = {prepared.kv_path}
    with pytest.raises(GatewayError) as refused, caplog.at_level(logging.WARNING):
        kv_store(stub, attempts=2).write(prepared, SecretStr(SECRET))
    assert refused.value.code is AiErrorCode.CREDENTIAL_UNAVAILABLE
    assert "credential.kv_write_failed" in caplog.text
    row = versions(identity.credential_id)[1]
    assert row["material_committed_at"] is None and row["aborted_at"] is None


@pytest.mark.parametrize("update_granted", [False, True])
def test_foreign_material_at_the_path_is_never_adopted(
    stub: StubKv, store: VaultKvCredentialStore, update_granted: bool
) -> None:
    stub.update_granted = update_granted  # a 403 under the policy, else a cas 400
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    store.write(prepared, SecretStr(SECRET))
    store.write(prepared, SecretStr(SECRET))  # its own material: written
    for forged in ("prepare_id", "deployment_id", "credential_id", "version"):
        payload = dict(stub.paths[prepared.kv_path])
        stub.paths[prepared.kv_path] = {**payload, forged: "foreign"}
        with pytest.raises(ForeignMaterialError):
            store.write(prepared, SecretStr(SECRET))
        stub.paths[prepared.kv_path] = payload
    assert stub.paths[prepared.kv_path]["secret"] == SECRET


# --- steps 1 and 3 ----------------------------------------------------------------------------


def test_one_write_in_flight_per_credential(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    first = prepare(store, identity, SECRET)
    with pytest.raises(WriteInFlightError):
        prepare(store, identity, OTHER)
    store.write(first, SecretStr(SECRET))
    assert commit(store, first) is not None
    second = prepare(store, identity, OTHER)
    assert (second.version, second.base_version) == (2, 1)
    assert credential_row(identity.credential_id)["next_version"] == 3


def test_a_commit_that_was_overtaken_moves_nothing(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    stale = prepare(store, identity, OTHER)
    with deps.db_engine.begin() as c:
        store.abort(c, stale)  # rolled back meanwhile
    assert commit(store, stale) is None
    newer = written(store, identity, OTHER)  # the pointer moved past ``stale``'s base
    assert newer.version == 3 and commit(store, stale) is None
    assert credential_row(identity.credential_id)["current_version"] == 3
    rows = versions(identity.credential_id)
    assert (
        rows[2]["aborted_at"] is not None and rows[2]["material_committed_at"] is None
    )


def test_a_new_credential_rolled_back_before_its_commit_stays_deleted(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    with deps.db_engine.begin() as c:
        store.abort(c, prepared)
        store.delete(c, identity.credential_id)  # the scheduler's rollback
    assert commit(store, prepared) is None
    row = credential_row(identity.credential_id)
    assert (row["status"], row["current_version"]) == ("deleted", None)


def test_the_single_transaction_writes_are_refused(
    store: VaultKvCredentialStore,
) -> None:
    identity = vault_credential()
    with deps.db_engine.begin() as c:
        for write in (store.store, store.replace):
            with pytest.raises(TypeError, match="three steps"):
                write(c, identity, SecretStr(SECRET))


def test_a_prepared_version_counts_as_held_for_duplicates(
    store: VaultKvCredentialStore,
) -> None:
    first = vault_credential()
    second = vault_credential(provider_id=first.provider_id, tenant_id=first.tenant_id)
    prepare(store, first, SECRET)  # in flight, not committed
    with deps.db_engine.connect() as c:
        assert store.duplicate_in_scope(c, second, SecretStr(SECRET))
        assert not store.duplicate_in_scope(c, second, SecretStr(OTHER))
    assert set(store.fingerprints(first, SecretStr(SECRET))) == {
        store.fingerprint_version
    }


# --- deletion, destruction and the scheduler's store ------------------------------------------


def test_destruction_marks_the_row_and_the_metadata_delete_follows(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    one = written(store, identity, SECRET)
    written(store, identity, OTHER)
    with deps.db_engine.begin() as c:
        store.destroy(c, identity.credential_id, 1)
    row = versions(identity.credential_id)[1]
    assert row["material_destroyed_at"] is not None and row["fingerprint"] is None
    assert row["kv_path"] == one.kv_path  # the tombstone's locator
    unavailable(store.resolve_for_cleanup(identity.credential_id, 1))
    stub.failing_deletes = True
    assert store.purge(one.kv_path) is False
    stub.failing_deletes, stub.deletes_ignored = False, True
    assert store.purge(one.kv_path) is False  # a read still finds it
    stub.deletes_ignored = False
    assert store.purge(one.kv_path) is True and one.kv_path not in stub.paths
    assert stub.kv_calls("DELETE") == [f"metadata/{one.kv_path}"] * 3
    with pytest.raises(ValueError, match="outside"):
        store.purge(f"ai-gateway/{uuid.uuid4()}/{identity.credential_id}/v1")
    assert not [c for c in stub.calls if "undelete" in c["path"]]


def test_the_scheduler_store_holds_no_fingerprint_key(stub: StubKv) -> None:
    scheduler = kv_store(stub, scheduler=True)
    with pytest.raises(RuntimeError, match="no fingerprint key"):
        _ = scheduler.fingerprint_version
    with deps.db_engine.connect() as c:
        scheduler.check_coverage(c)  # the mount only
    assert stub.kv_calls("GET", "config") == ["config"]


def test_key_rotation_refingerprints_from_the_kv_material(stub: StubKv) -> None:
    old = KeyMaterial(os.urandom(32), Path("/run/secrets/fp-old"))
    new = KeyMaterial(os.urandom(32), Path("/run/secrets/fp-new"))
    before = kv_store(stub, fingerprints=FingerprintKeys(old))
    identity = vault_credential()
    written(before, identity, SECRET)
    rotating = kv_store(stub, fingerprints=FingerprintKeys(new, old))
    only_new = kv_store(stub, fingerprints=FingerprintKeys(new))
    with deps.db_engine.begin() as c:
        assert rotating.rewrap(c) == 0
        assert rotating.generations(c).kek == {}
        assert rotating.generations(c).fingerprint == {before.fingerprint_version: 1}
        rotating.check_coverage(c)
        with pytest.raises(KeyCoverageError):
            only_new.check_coverage(c)
        assert rotating.refingerprint(c) == 1
        assert rotating.generations(c).fingerprint == {rotating.fingerprint_version: 1}
        only_new.check_coverage(c)
        assert rotating.refingerprint(c) == 0
    with deps.db_engine.connect() as c:
        assert only_new.duplicate_in_scope(
            c,
            vault_credential(
                provider_id=identity.provider_id, tenant_id=identity.tenant_id
            ),
            SecretStr(SECRET),
        )


# --- the mount and health -----------------------------------------------------------------


@pytest.mark.parametrize("value", ["0s", 0, "0", "", None])
def test_a_mount_that_deletes_nothing_by_age_is_accepted(
    stub: StubKv, store: VaultKvCredentialStore, value: object
) -> None:
    stub.delete_version_after = value
    with deps.db_engine.connect() as c:
        store.check_coverage(c)
    result = asyncio.run(store.health())
    assert result.status is HealthStatus.OK
    assert result.meta == {"backend": "vault", "kv_mount": "kv"}


def test_a_mount_that_deletes_versions_by_age_refuses_boot_and_health(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    stub.delete_version_after = "768h"
    with deps.db_engine.connect() as c, pytest.raises(KvMountError, match="768h|age"):
        store.check_coverage(c)
    assert asyncio.run(store.health()).status is HealthStatus.FAIL
    stub.delete_version_after = "0s"
    stub.down = True
    failed = asyncio.run(store.health())
    assert (failed.status, failed.error) == (HealthStatus.FAIL, "KekError")


def test_malformed_vault_answers_are_failures(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    kv = store.kv
    stub.paths[f"{stub.prefix}/odd"] = "not-a-mapping"  # type: ignore[assignment]
    with pytest.raises(KekError):
        kv.read(f"{stub.prefix}/odd")
    stub.list_answer = "not-a-list"
    with pytest.raises(KekError):
        kv.list(stub.prefix)
    stub.list_answer = None
    assert kv.list(f"{stub.prefix}/nothing-here") == []
    assert kv.exists(f"{stub.prefix}/odd") and not kv.exists(f"{stub.prefix}/none")
    with pytest.raises(KekError):
        kv.read("outside/the-policy")  # 403, twice (a fresh login in between)


def test_neither_the_token_nor_a_secret_is_ever_shown(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    identity = vault_credential()
    written(store, identity, SECRET)
    stub.down = True
    unavailable(store.resolve_for_execution(identity.credential_id, 1))
    texts = [repr(store), repr(store.kv), caplog.text]
    joined = "\n".join(texts)
    assert "VaultKv(mount='kv'" in joined
    for secret in (STATIC_TOKEN, SECRET):
        assert secret not in joined


# --- D-43: what an artifact still needs is never deleted ------------------------------------


def _artifact_on(
    identity: Any, version: int, status: str = "pending_delete"
) -> uuid.UUID:
    with deps.db_engine.begin() as c:
        world = {
            "provider_id": identity.provider_id,
            "model_id": factories.model(c, identity.provider_id),
            "profile_id": factories.profile(c),
            "credential_id": identity.credential_id,
        }
        execution_id = factories.execution(c, world, ocr=True)
        artifact_id = factories.artifact(
            c, world, execution_id, credential_version=version
        )
    if status != "uploading":  # moved there as its transitions would
        as_superuser(
            sa.update(ai_provider_remote_artifact)
            .where(ai_provider_remote_artifact.c.id == artifact_id)
            .values(status=status, remote_artifact_id=f"file-{artifact_id.hex[:8]}")
        )
    return artifact_id


def test_a_deleted_credential_keeps_an_artifacts_version_until_its_row_is_gone(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    artifact_id = _artifact_on(identity, 1)
    with deps.db_engine.begin() as c:
        store.delete(c, identity.credential_id)
    reconciler = KvReconciler(deps.db_engine, store, grace_seconds=0, cleaner=None)
    assert reconciler.destroy() == {"destroyed": 0, "paths_deleted": 0}
    # The cleanup job reads it with a normal KV read; nothing was deleted.
    assert reveal(store.resolve_for_cleanup(identity.credential_id, 1)) == SECRET
    assert stub.kv_calls("DELETE") == []
    with deps.db_engine.begin() as c:
        c.execute(
            sa.delete(ai_provider_remote_artifact).where(
                ai_provider_remote_artifact.c.id == artifact_id
            )
        )
    assert reconciler.destroy() == {"destroyed": 1, "paths_deleted": 1}
    assert stub.kv_calls("DELETE") == [f"metadata/{prepared.kv_path}"]
    assert stub.paths == {}
    assert versions(identity.credential_id)[1]["material_destroyed_at"] is not None


def test_eleven_rotations_keep_an_artifacts_version_one_readable(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    _artifact_on(identity, 1, status="active")
    for n in range(2, 13):
        written(store, identity, f"{OTHER}-{n}")
    reconciler = KvReconciler(deps.db_engine, store, grace_seconds=0, cleaner=None)
    assert reconciler.destroy() == {"destroyed": 10, "paths_deleted": 10}
    assert reveal(store.resolve_for_cleanup(identity.credential_id, 1)) == SECRET
    assert sorted(stub.paths) == sorted(
        [store.path(identity.credential_id, 1), store.path(identity.credential_id, 12)]
    )
    assert reveal(store.resolve_for_execution(identity.credential_id, 12)).endswith(
        "-12"
    )


# --- construction --------------------------------------------------------------------------


def _settings(**overrides: Any) -> Any:
    values: dict[str, Any] = {
        "AI_CREDENTIAL_STORAGE_BACKEND": "vault",
        "AI_VAULT_ADDR": ADDR,
        "AI_VAULT_AUTH_METHOD": "approle",
        "AI_VAULT_TOKEN_FILE": None,
        "AI_VAULT_ROLE_ID_FILE": Path("/run/secrets/role"),
        "AI_VAULT_SECRET_ID_FILE": Path("/run/secrets/secret"),
        "AI_VAULT_CA_FILE": None,
        "AI_VAULT_KV_MOUNT": "ai-kv",
        "AI_VAULT_KV_PATH_PREFIX": "ai-gateway",
        "AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS": 5,
        "fingerprint_key": FINGERPRINT_KEY,
        "previous_fingerprint_key": None,
        "is_scheduler": False,
        "deployment_id": DEPLOYMENT_ID,
    }
    return SimpleNamespace(**{**values, **overrides})


def test_the_factory_builds_the_kv_store_without_contacting_vault() -> None:
    store = build_credential_store(_settings(), deps.db_engine)
    assert isinstance(store, VaultKvCredentialStore)
    assert store.namespace == f"ai-gateway/{DEPLOYMENT_ID}"
    assert "VaultKv(mount='ai-kv'" in repr(store)
    scheduler = build_credential_store(
        _settings(fingerprint_key=None, is_scheduler=True), deps.db_engine
    )
    assert isinstance(scheduler, VaultKvCredentialStore)
    with pytest.raises(RuntimeError):
        _ = scheduler.fingerprint_version
    with pytest.raises(UnsupportedBackendError, match="fingerprint key"):
        build_credential_store(_settings(fingerprint_key=None), deps.db_engine)


def test_the_kv_reconciler_is_wired_on_the_vault_backend_only() -> None:
    assert deps.kv_reconciler is None  # the test deployment is ``database``


def test_a_version_planted_without_its_prepare_resolves_nowhere(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    # A row restored with a path and no committed material is never executable.
    identity = vault_credential()
    prepared = prepare(store, identity, SECRET)
    store.write(prepared, SecretStr(SECRET))
    unavailable(store.resolve_for_cleanup(identity.credential_id, 1))
