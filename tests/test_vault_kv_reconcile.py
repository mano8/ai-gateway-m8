"""
The ``vault`` backend's scheduler side: :class:`KvReconciler` (T24, C-06, D-43).

Prepare recovery, the namespace reconciliation, material loss, the D-43
orphan-provider workflow, destruction, and their place in the
``credentials`` and ``restore`` jobs and in ``restore reconcile --vault``.
A crash is the protocol stopped between two steps; a restore is the
database rewound with its triggers off, as a snapshot would leave it; Vault
is :class:`StubKv`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any, cast

import pytest
import sqlalchemy as sa
from ai_sdk_m8.schemas.management import ProviderType, ScopeType
from pydantic import SecretStr
from sqlalchemy.exc import IntegrityError

from ai_gateway import restore
from ai_gateway.controllers.audit import Actor
from ai_gateway.core import deps
from ai_gateway.core.config import settings
from ai_gateway.core.metrics import CREDENTIAL_MATERIAL_LOST, VAULT_ORPHAN_PATHS
from ai_gateway.credentials.kek import KekError
from ai_gateway.credentials.kv import VaultKvCredentialStore
from ai_gateway.credentials.kv_orphans import OrphanCleaner
from ai_gateway.credentials.kv_reconcile import KvReconciler, ScanResult
from ai_gateway.credentials.store import ResolvedSecret
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.audit import ai_admin_audit, ai_credential_audit
from ai_gateway.db_models.credential_version import ai_credential_version
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.installation import ai_restore_state
from ai_gateway.db_models.registry import ai_provider
from ai_gateway.execution.artifact_jobs import ArtifactPolicy
from ai_gateway.execution.artifact_scheduler import ArtifactScheduler
from ai_gateway.execution.artifacts import file_prefix
from ai_gateway.restore import RestorePolicy
from ai_gateway.scheduler.jobs import JobContext, build_jobs
from ai_gateway.scheduler.lease import LeaseKeeper
from kv_stub import (
    DEPLOYMENT_ID,
    OTHER_DEPLOYMENT,
    StubKv,
    age_versions,
    as_superuser,
    commit,
    credential_row,
    kv_store,
    prepare,
    vault_credential,
    versions,
    written,
)
from mistral_stub import MistralStub
from ocr_world import POLICY, mistral, scheduler
import factories

pytestmark = pytest.mark.usefixtures("clean_db")

_A, _C, _V, _R = (
    ai_provider_remote_artifact,
    ai_credential,
    ai_credential_version,
    ai_restore_state,
)
SECRET = "sk-kv-first-" + "Hq2" * 12
OTHER = "sk-kv-second-" + "Pn8" * 12
GRACE = 300


class Cleaner:
    """An orphan cleaner that records what it was asked."""

    def __init__(self, outcome: bool | None = True, *, permitted: bool = True) -> None:
        self.outcome = outcome
        self.permitted = permitted
        self.asked: list[tuple[str, bool | None]] = []
        self.cleaned: list[tuple[uuid.UUID, str]] = []

    def orphan_listing_permitted(
        self, scope_type: str, incident_listing_consent: bool | None
    ) -> bool:
        self.asked.append((scope_type, incident_listing_consent))
        return self.permitted

    async def clean_orphan(self, provider: Any, secret: ResolvedSecret) -> bool | None:
        self.cleaned.append((provider["id"], secret.reveal()))
        return self.outcome


@pytest.fixture
def stub() -> StubKv:
    return StubKv()


@pytest.fixture
def store(stub: StubKv) -> VaultKvCredentialStore:
    return kv_store(stub)


@pytest.fixture(autouse=True)
def no_restore() -> Iterator[None]:
    """``ai_restore_state`` is kept across tests: leave it as found."""
    yield
    with deps.db_engine.begin() as c:
        c.execute(
            sa.update(_R).values(
                {column.name: None for column in _R.columns if column.name != "id"}
            )
        )


def reconciler(
    store: VaultKvCredentialStore,
    cleaner: OrphanCleaner | None = None,
    grace: int = GRACE,
) -> KvReconciler:
    return KvReconciler(deps.db_engine, store, grace_seconds=grace, cleaner=cleaner)


def reconcile(work: KvReconciler, fence: Any = None) -> ScanResult:
    return asyncio.run(work.reconcile(fence))


def credential_actions() -> list[str]:
    with deps.db_engine.connect() as c:
        return list(
            c.execute(
                sa.select(ai_credential_audit.c.action).order_by(
                    ai_credential_audit.c.id
                )
            ).scalars()
        )


def admin_audit() -> list[Any]:
    with deps.db_engine.connect() as c:
        return list(
            c.execute(
                sa.select(ai_admin_audit).order_by(ai_admin_audit.c.id)
            ).mappings()
        )


def restored_before(credential_id: uuid.UUID, version: int) -> None:
    """``ai_db`` rewound to a snapshot taken before ``version`` was prepared."""
    as_superuser(
        sa.delete(_V).where(
            _V.c.credential_id == credential_id, _V.c.version >= version
        ),
        sa.update(_C)
        .where(_C.c.id == credential_id)
        .values(next_version=version, current_version=version - 1),
    )


def forgotten(credential_id: uuid.UUID) -> None:
    """``ai_db`` rewound to before the credential existed at all."""
    as_superuser(
        sa.delete(_V).where(_V.c.credential_id == credential_id),
        sa.delete(_C).where(_C.c.id == credential_id),
    )


def artifact_on(identity: Any, status: str, reason: str | None = None) -> uuid.UUID:
    with deps.db_engine.begin() as c:
        world = {
            "provider_id": identity.provider_id,
            "model_id": factories.model(c, identity.provider_id),
            "profile_id": factories.profile(c),
            "credential_id": identity.credential_id,
        }
        execution_id = factories.execution(c, world, ocr=True)
        artifact_id = factories.artifact(c, world, execution_id)
    values: dict[str, Any] = {"status": status, "status_reason": reason}
    if status != "uploading":
        values["remote_artifact_id"] = f"file-{artifact_id.hex[:8]}"
    as_superuser(sa.update(_A).where(_A.c.id == artifact_id).values(**values))
    return artifact_id


def artifact_rows() -> dict[uuid.UUID, Any]:
    with deps.db_engine.connect() as c:
        return {row["id"]: row for row in c.execute(sa.select(_A)).mappings()}


# --- C-06 prepare recovery: a crash between the steps -------------------------------------


def test_a_crash_after_the_prepare_leaves_neither_path_nor_row(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    prepare(store, identity, OTHER)  # the process dies here
    work = reconciler(store)
    assert work.recover() == []  # inside the grace: still in flight
    age_versions(identity.credential_id)
    assert work.recover() == [(identity.credential_id, 2)]
    rows = versions(identity.credential_id)
    assert (
        rows[2]["aborted_at"] is not None and rows[2]["material_committed_at"] is None
    )
    assert store.path(identity.credential_id, 2) not in stub.paths
    assert credential_row(identity.credential_id)["current_version"] == 1
    assert credential_actions()[-1] == "credential.prepare_rolled_back"
    assert work.recover() == []  # its number stays burned
    again = written(store, identity, OTHER)
    assert again.version == 3


def test_a_crash_after_the_kv_write_rolls_the_path_back(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    prepared = prepare(store, identity, OTHER)
    store.write(prepared, SecretStr(OTHER))  # the process dies here
    age_versions(identity.credential_id)
    assert reconciler(store).recover() == [(identity.credential_id, 2)]
    assert prepared.kv_path not in stub.paths
    assert versions(identity.credential_id)[2]["aborted_at"] is not None
    assert credential_row(identity.credential_id)["current_version"] == 1
    assert stub.kv_calls("DELETE") == [f"metadata/{prepared.kv_path}"]


def test_a_crash_after_the_commit_is_left_untouched(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    written(store, identity, OTHER)  # the process dies after the commit
    age_versions(identity.credential_id)
    work = reconciler(store, Cleaner())
    assert work.recover() == []
    scan = reconcile(work)
    assert scan.settled and scan.counts["material_lost"] == 0
    assert len(stub.paths) == 2 and stub.kv_calls("DELETE") == []
    assert credential_row(identity.credential_id)["current_version"] == 2


def test_a_new_credential_that_never_committed_becomes_deleted(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    prepare(store, identity, SECRET)
    age_versions(identity.credential_id)
    assert reconciler(store).recover() == [(identity.credential_id, 1)]
    row = credential_row(identity.credential_id)
    assert (row["status"], row["current_version"]) == ("deleted", None)
    with deps.db_engine.connect() as c:
        metadata = c.execute(
            sa.select(ai_credential_audit.c.metadata).where(
                ai_credential_audit.c.action == "credential.prepare_rolled_back"
            )
        ).scalar_one()
    assert metadata == {
        "version": 1,
        "path_deleted": True,
        "status": {"before": "provisioning", "after": "deleted"},
    }


def test_a_provisioning_credential_with_committed_material_is_kept(
    store: VaultKvCredentialStore,
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    as_superuser(
        sa.update(_C)
        .where(_C.c.id == identity.credential_id)
        .values(status="provisioning")
    )
    prepare(store, identity, OTHER)
    age_versions(identity.credential_id)
    assert reconciler(store).recover() == [(identity.credential_id, 2)]
    assert credential_row(identity.credential_id)["status"] == "provisioning"


def test_recovery_honours_its_fence_and_a_row_that_moved_on(
    store: VaultKvCredentialStore,
) -> None:
    identity = vault_credential()
    prepare(store, identity, SECRET)
    age_versions(identity.credential_id)
    work = reconciler(store)
    assert work.recover(sa.false()) == []
    assert work._roll_back(identity.credential_id, 1, sa.false(), None) is False
    assert versions(identity.credential_id)[1]["aborted_at"] is None


def test_a_write_delayed_past_its_rollback_never_becomes_current(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    late = prepare(store, identity, OTHER)
    age_versions(identity.credential_id)
    work = reconciler(store, Cleaner())
    assert work.recover() == [(identity.credential_id, 2)]
    store.write(late, SecretStr(OTHER))  # the delayed write lands now
    assert commit(store, late) is None  # and its commit is refused
    newer = written(store, identity, OTHER + "-3")
    assert (newer.version, newer.base_version) == (3, 1)
    assert newer.prepare_id != late.prepare_id
    assert versions(identity.credential_id)[3]["prepare_id"] == newer.prepare_id
    age_versions(identity.credential_id)
    scan = reconcile(work)
    assert scan.counts["stray_deleted"] == 1
    assert late.kv_path not in stub.paths
    assert credential_row(identity.credential_id)["current_version"] == 3


def test_a_young_stray_waits_for_the_grace(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    late = prepare(store, identity, OTHER)
    with deps.db_engine.begin() as c:
        store.abort(c, late)
    store.write(late, SecretStr(OTHER))
    scan = reconcile(reconciler(store))
    assert scan.counts["stray_deleted"] == 0 and late.kv_path in stub.paths


# --- reconciliation of the namespace ------------------------------------------------------


def test_reconciliation_lists_only_this_installations_namespace(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    theirs = f"ai-gateway/{OTHER_DEPLOYMENT}/{identity.credential_id}/v1"
    stub.paths[theirs] = {"secret": "theirs"}
    stub.paths[f"ai-gateway/{OTHER_DEPLOYMENT}/{uuid.uuid4()}/v7"] = {"secret": "x"}
    cleaner = Cleaner()
    scan = reconcile(reconciler(store, cleaner))
    assert scan.settled and cleaner.cleaned == []
    listed = stub.kv_calls("LIST")
    assert listed and all(
        call.startswith(f"metadata/ai-gateway/{DEPLOYMENT_ID}") for call in listed
    )
    assert theirs in stub.paths and stub.kv_calls("DELETE") == []
    other = kv_store(stub)
    other.deployment_id = OTHER_DEPLOYMENT
    assert other.namespace == f"ai-gateway/{OTHER_DEPLOYMENT}"


def test_keys_that_are_not_version_paths_are_counted_and_left_alone(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    namespace = store.namespace
    cid = uuid.uuid4()
    planted = [
        f"{namespace}/not-a-uuid/v1",
        f"{namespace}/{str(cid).upper()}/v1",
        f"{namespace}/{cid}/notes",
        f"{namespace}/{cid}/v0",
        f"{namespace}/{uuid.uuid4()}",
    ]
    for path in planted:
        stub.paths[path] = {}
    scan = reconcile(reconciler(store, Cleaner()))
    assert scan.complete and scan.counts["unknown_keys"] == 5
    assert all(path in stub.paths for path in planted)
    assert scan.summary()["unknown_keys"] == 5


def test_an_incomplete_listing_or_a_lost_fence_changes_nothing(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    empty = reconcile(reconciler(store))
    assert empty.settled and empty.summary() == {
        "complete": True,
        "material_lost": 0,
        "next_version_raised": 0,
        "unknown_keys": 0,
    }
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    del stub.paths[prepared.kv_path]
    stub.failing_lists = True
    scan = reconcile(reconciler(store))
    assert not scan.complete and not scan.settled
    stub.failing_lists = False
    assert not reconcile(reconciler(store), sa.false()).complete
    assert versions(identity.credential_id)[1]["material_lost_at"] is None


def test_destroyed_material_that_came_back_is_deleted_again(
    stub: StubKv, store: VaultKvCredentialStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = vault_credential()
    one = written(store, identity, SECRET)
    written(store, identity, OTHER)
    work = reconciler(store)
    stub.failing_deletes = True
    assert work.destroy() == {"destroyed": 1, "paths_deleted": 0}
    stub.failing_deletes = False
    assert one.kv_path in stub.paths  # a destroyed row with a path
    lives = iter([True, False])
    monkeypatch.setattr(work, "_live", lambda fence: next(lives))
    assert reconcile(work).counts["destroyed_path_deleted"] == 0  # fence lost
    monkeypatch.undo()
    assert reconcile(work).counts["destroyed_path_deleted"] == 1
    assert one.kv_path not in stub.paths


def test_an_aborted_path_that_cannot_be_read_keeps_the_scan_open(
    stub: StubKv, store: VaultKvCredentialStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    late = prepare(store, identity, OTHER)
    with deps.db_engine.begin() as c:
        store.abort(c, late)
    store.write(late, SecretStr(OTHER))
    age_versions(identity.credential_id)
    work = reconciler(store)
    stub.failing_reads = {late.kv_path}
    assert not reconcile(work).complete
    stub.failing_reads = set()
    real = store.kv.read
    monkeypatch.setattr(store.kv, "read", lambda path: None)  # gone meanwhile
    assert reconcile(work).counts["stray_deleted"] == 0
    monkeypatch.setattr(store.kv, "read", real)
    lives = iter([True, False])
    monkeypatch.setattr(work, "_live", lambda fence: next(lives))
    assert reconcile(work).counts["stray_deleted"] == 0  # fence lost
    assert late.kv_path in stub.paths


def test_an_aborted_row_whose_path_holds_another_write_is_an_orphan(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    late = prepare(store, identity, OTHER)
    with deps.db_engine.begin() as c:
        store.abort(c, late)
    store.write(late, SecretStr(OTHER))
    stub.paths[late.kv_path]["prepare_id"] = "f" * 32  # not this row's write
    age_versions(identity.credential_id)
    cleaner = Cleaner()
    scan = reconcile(reconciler(store, cleaner))
    assert scan.counts["stray_deleted"] == 0 and scan.counts["orphan_cleaned"] == 1
    assert cleaner.cleaned == [(identity.provider_id, OTHER)]


# --- after a restore: numbers never reused, orphans through the provider --------------------


def test_after_a_restore_no_rotation_reuses_a_number_a_path_holds(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    written(store, identity, OTHER)
    restored_before(identity.credential_id, 2)  # the snapshot predates rotation 2
    assert credential_row(identity.credential_id)["next_version"] == 2
    cleaner = Cleaner()
    scan = reconcile(reconciler(store, cleaner))
    assert scan.counts["next_version_raised"] == 1
    assert scan.counts["orphan_cleaned"] == 1
    assert cleaner.cleaned == [(identity.provider_id, OTHER)]  # before the destroy
    assert store.path(identity.credential_id, 2) not in stub.paths
    assert credential_row(identity.credential_id)["next_version"] == 3
    rotated = written(store, identity, OTHER + "-again")
    assert rotated.version == 3
    actions = credential_actions()
    assert "credential.next_version_raised" in actions
    (reconciled,) = [
        row
        for row in admin_audit()
        if row["action"] == "credential.vault_orphan_reconciled"
    ]
    assert reconciled["metadata"] == {
        "version": 2,
        "provider_id": str(identity.provider_id),
        "provider_files_cleaned": True,
    }


def test_a_late_write_after_the_first_restore_scan_is_reconciled_as_an_orphan(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    late = prepare(store, identity, OTHER)
    restored_before(identity.credential_id, 2)  # the prepare is not in the snapshot
    cleaner = Cleaner()
    work = reconciler(store, cleaner)
    first = reconcile(work)
    assert first.settled and cleaner.cleaned == []
    store.write(late, SecretStr(OTHER))  # released after the first scan
    age_versions(identity.credential_id)
    second = reconcile(work)
    assert second.counts["orphan_cleaned"] == 1 and second.counts["stray_deleted"] == 0
    assert cleaner.cleaned == [(identity.provider_id, OTHER)]
    assert late.kv_path not in stub.paths


def test_an_orphan_waits_or_goes_to_manual_reconciliation(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    orphan = written(store, identity, OTHER)
    restored_before(identity.credential_id, 2)
    path = orphan.kv_path
    # no cleaner (the restore command has none): retried next pass
    assert reconcile(reconciler(store)).counts["orphan_pending"] == 1
    # a cleaner that cannot finish, a fence lost, a delete that fails: retried
    assert reconcile(reconciler(store, Cleaner(False))).counts["orphan_pending"] == 1
    stub.failing_deletes = True
    assert reconcile(reconciler(store, Cleaner())).counts["orphan_pending"] == 1
    stub.failing_deletes = False
    pending = reconcile(reconciler(store, Cleaner(False)))
    assert not pending.settled
    assert VAULT_ORPHAN_PATHS.labels(state="pending")._value.get() == 1
    # a listing D-43 does not permit under this key: manual, never used
    with caplog.at_level(logging.WARNING):
        manual = reconcile(reconciler(store, Cleaner(permitted=False)))
    assert (
        manual.counts["orphan_manual"] == 1 and "listing_not_permitted" in caplog.text
    )
    assert VAULT_ORPHAN_PATHS.labels(state="manual")._value.get() == 1
    assert path in stub.paths
    # a provider that keeps no files: nothing to clean, the path is destroyed
    cleaned = reconcile(reconciler(store, Cleaner(None)))
    assert cleaned.counts["orphan_cleaned"] == 1 and path not in stub.paths
    assert admin_audit()[-1]["metadata"]["provider_files_cleaned"] is False


def test_an_orphan_of_an_unknown_provider_or_identity_is_manual(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    identity = vault_credential(ScopeType.GLOBAL)
    written(store, identity, SECRET)
    forgotten(identity.credential_id)  # the whole credential postdates the snapshot
    path = store.path(identity.credential_id, 1)
    payload = dict(stub.paths[path])
    cleaner = Cleaner()
    cases: list[dict[str, Any]] = [
        {"provider_id": "not-a-uuid"},
        {"provider_id": str(uuid.uuid4())},
        {"endpoint_fingerprint": "0" * 64},
        {"deployment_id": OTHER_DEPLOYMENT},
        {"credential_id": str(uuid.uuid4())},
        {"version": 9},
        {"secret": None},
    ]
    with caplog.at_level(logging.WARNING):
        for change in cases:
            stub.paths[path] = {**payload, **change}
            scan = reconcile(reconciler(store, cleaner))
            assert scan.counts["orphan_manual"] == 1, change
    assert cleaner.cleaned == [] and path in stub.paths
    assert "provider_unknown" in caplog.text and "identity_mismatch" in caplog.text
    stub.paths[path] = payload
    scan = reconcile(reconciler(store, cleaner))
    assert scan.counts["orphan_cleaned"] == 1
    assert cleaner.asked == [("global", None)]  # no row: no consent recorded


def test_an_orphan_that_cannot_be_read_or_has_gone_is_retried(
    stub: StubKv, store: VaultKvCredentialStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    orphan = written(store, identity, OTHER)
    restored_before(identity.credential_id, 2)
    stub.failing_reads = {orphan.kv_path}
    assert reconcile(reconciler(store, Cleaner())).counts["orphan_pending"] == 1
    stub.failing_reads = set()
    monkeypatch.setattr(store.kv, "read", lambda path: None)
    assert reconcile(reconciler(store, Cleaner())).counts["orphan_gone"] == 1


def test_the_orphan_workflow_reaches_the_provider_before_the_path_is_destroyed(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    account = MistralStub(list_status=500)
    prefix = file_prefix(POLICY.deployment_id)
    leftover = account.add(f"{prefix}{uuid.uuid4()}", key=OTHER, age=7200)
    foreign = account.add("tenant-invoice.pdf", key=OTHER, age=7200)

    async def body() -> tuple[ScanResult, bool, ScanResult]:
        async with mistral(account) as factory:
            cleaner = scheduler(factory)
            work = reconciler(store, cleaner)
            failed = await work.reconcile()  # the listing fails: the path stays
            kept = orphan.kv_path in stub.paths
            account.list_status = 200
            return failed, kept, await work.reconcile()

    with deps.db_engine.begin() as c:
        provider_id = factories.provider(
            c,
            provider_type=ProviderType.MISTRAL.value,
            base_url="http://api.provider.test",
        )
    identity = vault_credential(ScopeType.GLOBAL, provider_id=provider_id)
    written(store, identity, SECRET)
    orphan = written(store, identity, OTHER)
    restored_before(identity.credential_id, 2)
    failed, kept, done = asyncio.run(body())
    assert failed.counts["orphan_pending"] == 1 and kept
    assert done.counts["orphan_cleaned"] == 1 and orphan.kv_path not in stub.paths
    assert leftover not in account.files and foreign in account.files
    assert {key for _, _, key in account.requests("DELETE")} == {OTHER}


# --- material loss (D-43 (l)) -------------------------------------------------------------


def test_a_path_removed_by_hand_marks_the_material_lost(
    stub: StubKv, store: VaultKvCredentialStore, caplog: pytest.LogCaptureFixture
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    parked = {
        status: artifact_on(identity, status)
        for status in ("uploading", "active", "pending_delete", "uploading_unknown_id")
    }
    unproven = artifact_on(identity, "manual_cleanup_required", "absence_unproven")
    del stub.paths[prepared.kv_path]  # an operator's hand
    before = CREDENTIAL_MATERIAL_LOST._value.get()
    with caplog.at_level(logging.WARNING):
        scan = reconcile(reconciler(store, Cleaner()))
    assert scan.counts["material_lost"] == 1
    assert CREDENTIAL_MATERIAL_LOST._value.get() == before + 1
    assert "credential_material_lost" in caplog.text
    row = versions(identity.credential_id)[1]
    assert row["material_lost_at"] is not None and row["material_destroyed_at"] is None
    rows = artifact_rows()
    for artifact_id in [*parked.values(), unproven]:
        assert rows[artifact_id]["status"] == "manual_cleanup_required"
        assert rows[artifact_id]["status_reason"] == "material_lost"
    assert credential_row(identity.credential_id)["status"] == "reprovision_required"
    with deps.db_engine.connect() as c:
        metadata = c.execute(
            sa.select(ai_credential_audit.c.metadata).where(
                ai_credential_audit.c.action == "credential.material_lost"
            )
        ).scalar_one()
    assert metadata["artifacts_parked"] == 5
    assert metadata["status"] == {"before": "active", "after": "reprovision_required"}
    # No secret proves anything any more: only accept-residual closes these rows.
    assert asyncio.run(deps.artifact_scheduler.revisit_parked()) == []
    again = reconcile(reconciler(store, Cleaner()))
    assert again.counts["material_lost"] == 0  # marked once


def test_a_lost_retired_or_disabled_version_keeps_its_credential_status(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    one = written(store, identity, SECRET)
    written(store, identity, OTHER)
    del stub.paths[one.kv_path]
    assert reconcile(reconciler(store)).counts["material_lost"] == 1
    assert credential_row(identity.credential_id)["status"] == "active"
    disabled = vault_credential()
    lost = written(store, disabled, SECRET + "-d")
    as_superuser(
        sa.update(_C).where(_C.c.id == disabled.credential_id).values(status="disabled")
    )
    del stub.paths[lost.kv_path]
    assert reconcile(reconciler(store)).counts["material_lost"] == 1
    assert credential_row(disabled.credential_id)["status"] == "disabled"


def test_material_loss_is_never_concluded_from_a_listing_race(
    stub: StubKv, store: VaultKvCredentialStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    work = reconciler(store)
    real = work._listing

    def hiding() -> Any:
        listing = real()
        listing.found.clear()  # the listing missed it; a direct read finds it
        return listing

    monkeypatch.setattr(work, "_listing", hiding)
    assert reconcile(work).counts["material_lost"] == 0

    def failing(path: str) -> bool:
        raise KekError("down")

    monkeypatch.setattr(store.kv, "exists", failing)
    assert reconcile(work).counts["material_lost"] == 0
    monkeypatch.undo()
    del stub.paths[prepared.kv_path]
    as_superuser(  # committed after the scan began: not judged by it
        sa.update(_V)
        .where(_V.c.credential_id == identity.credential_id)
        .values(material_committed_at=sa.func.now() + timedelta(hours=1))
    )
    assert reconcile(work).counts["material_lost"] == 0
    assert versions(identity.credential_id)[1]["material_lost_at"] is None


def test_a_mark_that_lost_its_race_counts_nothing(
    stub: StubKv, store: VaultKvCredentialStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = vault_credential()
    prepared = written(store, identity, SECRET)
    del stub.paths[prepared.kv_path]
    work = reconciler(store)
    monkeypatch.setattr(work, "_mark_lost", lambda *args: False)
    assert reconcile(work).counts["material_lost"] == 0


def test_marking_honours_its_fence_and_marks_once(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    work = reconciler(store)
    live = _V.c.material_lost_at.is_(None)
    assert work._mark_lost(identity.credential_id, 1, live, sa.false()) is False
    assert work._mark_lost(identity.credential_id, 1, sa.false(), None) is False
    assert versions(identity.credential_id)[1]["material_lost_at"] is None
    assert work._raise({}, {}, None) == 0
    found = {(identity.credential_id, 5): store.path(identity.credential_id, 5)}
    rows = {identity.credential_id: credential_row(identity.credential_id)}
    assert work._raise(found, rows, sa.false()) == 0  # a stale fence raises nothing


def test_the_trigger_allows_material_lost_only_with_that_reason(
    store: VaultKvCredentialStore,
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    artifact_id = artifact_on(identity, "active")
    with pytest.raises(IntegrityError, match="D-43"):
        with deps.db_engine.begin() as c:
            c.execute(
                sa.update(_A)
                .where(_A.c.id == artifact_id)
                .values(status="manual_cleanup_required", status_reason="other")
            )
    with deps.db_engine.begin() as c:
        c.execute(
            sa.update(_A)
            .where(_A.c.id == artifact_id)
            .values(status="manual_cleanup_required", status_reason="material_lost")
        )


# --- the jobs and the restore state machine ----------------------------------------------


def test_the_credentials_job_recovers_reconciles_and_destroys(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    written(store, identity, OTHER)
    prepare(store, identity, OTHER + "-3")
    age_versions(identity.credential_id)
    ctx = JobContext(
        engine=deps.db_engine,
        artifacts=deps.artifact_scheduler,
        digests=deps.model_digests,
        restore=RestorePolicy(hold_seconds=1, spool_root=None, storage_backend="vault"),
        retention_days=90,
        spool_root=None,
        kv=reconciler(store, Cleaner()),
    )
    jobs = {job.name: job for job in build_jobs(ctx)}
    lease = LeaseKeeper(deps.db_engine, "kv-test").hold("credentials")
    assert lease is not None
    summary = cast(dict[str, Any], asyncio.run(jobs["credentials"].run(lease)))
    assert summary["recovered"] == 1 and summary["destroyed"] == 1
    assert summary["paths_deleted"] == 1
    assert summary["scan"]["complete"] is True
    restore_lease = LeaseKeeper(deps.db_engine, "kv-test").hold("restore")
    assert restore_lease is not None
    assert asyncio.run(jobs["restore"].run(restore_lease)) == {}  # no restore held


def test_a_vault_restore_completes_only_after_a_scan_begun_past_quiescence(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    policy = RestorePolicy(
        hold_seconds=1, spool_root=None, storage_backend="vault", quiescence_seconds=600
    )
    assert policy.vault
    restore.enter(deps.db_engine, policy, Actor("operator"))
    with deps.db_engine.connect() as c:
        state = c.execute(sa.select(_R)).mappings().one()
        quiescent = state["vault_quiescent_after"]
        assert quiescent > c.execute(sa.select(sa.func.now())).scalar_one()
    as_superuser(sa.update(_R).values(hold_until=sa.func.now() - timedelta(seconds=1)))
    ctx = JobContext(
        engine=deps.db_engine,
        artifacts=deps.artifact_scheduler,
        digests=deps.model_digests,
        restore=policy,
        retention_days=90,
        spool_root=None,
        kv=reconciler(store, Cleaner()),
    )
    job = {j.name: j for j in build_jobs(ctx)}["restore"]
    lease = LeaseKeeper(deps.db_engine, "kv-restore").hold("restore")
    assert lease is not None
    first = cast(dict[str, Any], asyncio.run(job.run(lease)))
    assert first["vault_scan"]["complete"] is True
    assert "external_reconciliation" not in first  # the scan began before quiescence
    assert (
        restore.record_vault_scan(deps.db_engine, quiescent - timedelta(seconds=1))
        is False
    )
    as_superuser(
        sa.update(_R).values(vault_quiescent_after=sa.func.now() - timedelta(seconds=1))
    )
    second = cast(dict[str, Any], asyncio.run(job.run(lease)))
    assert second["external_reconciliation"]["storage_backend"] == "vault"
    assert "vault_scan_started_at" in second["external_reconciliation"]
    assert "restore.vault_reconciled" in [row["action"] for row in admin_audit()]
    assert (
        restore.record_vault_scan(deps.db_engine, quiescent, fence=sa.false()) is False
    )


def test_an_unsettled_scan_records_nothing(
    stub: StubKv, store: VaultKvCredentialStore
) -> None:
    policy = RestorePolicy(hold_seconds=3600, spool_root=None, storage_backend="vault")
    restore.enter(deps.db_engine, policy, Actor("operator"))
    as_superuser(
        sa.update(_R).values(vault_quiescent_after=sa.func.now() - timedelta(hours=1))
    )
    ctx = JobContext(
        engine=deps.db_engine,
        artifacts=deps.artifact_scheduler,
        digests=deps.model_digests,
        restore=policy,
        retention_days=90,
        spool_root=None,
        kv=reconciler(store, Cleaner()),
    )
    job = {j.name: j for j in build_jobs(ctx)}["restore"]
    lease = LeaseKeeper(deps.db_engine, "kv-unsettled").hold("restore")
    assert lease is not None
    stub.failing_lists = True
    summary = asyncio.run(job.run(lease))
    assert summary == {"vault_scan": {"complete": False, "unknown_keys": 0}}
    with deps.db_engine.connect() as c:
        assert c.execute(sa.select(_R.c.external_scan_completed_at)).scalar() is None


def test_the_restore_step_waits_without_a_recorded_scan() -> None:
    policy = RestorePolicy(hold_seconds=1, spool_root=None, storage_backend="vault")
    restore.enter(deps.db_engine, policy, Actor("operator"))
    as_superuser(
        sa.update(_R).values(
            hold_until=sa.func.now() - timedelta(seconds=1),
            vault_quiescent_after=None,
        )
    )
    done = restore.advance(deps.db_engine, policy)
    assert "external_reconciliation" not in done
    with deps.db_engine.connect() as c:
        assert (
            c.execute(sa.select(_R.c.external_reconciliation_completed_at)).scalar()
            is None
        )
    assert RestorePolicy.from_settings(settings).quiescence_seconds == (
        settings.AI_VAULT_QUIESCENCE_SECONDS
    )
    assert not RestorePolicy.from_settings(settings).vault


def test_reconcile_vault_is_one_audited_operator_pass(
    stub: StubKv,
    store: VaultKvCredentialStore,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    identity = vault_credential()
    written(store, identity, SECRET)
    orphan = written(store, identity, OTHER)
    restored_before(identity.credential_id, 2)
    monkeypatch.setattr(deps, "kv_reconciler", reconciler(store))  # no cleaner
    assert restore.main(["reconcile", "--vault"]) == 1  # the orphan is pending
    out = json.loads(capsys.readouterr().out)
    assert out["settled"] is False and out["orphan_pending"] == 1
    monkeypatch.setattr(deps, "kv_reconciler", reconciler(store, Cleaner()))
    assert restore.main(["reconcile", "--vault"]) == 0
    assert json.loads(capsys.readouterr().out)["orphan_cleaned"] == 1
    assert orphan.kv_path not in stub.paths
    audits = [
        row for row in admin_audit() if row["action"] == "restore.vault_reconcile"
    ]
    assert len(audits) == 2 and audits[0]["actor_kind"] == "operator"
    with deps.db_engine.connect() as c:  # it entered no restore state
        assert c.execute(sa.select(_R.c.detected_at)).scalar() is None


# --- the artifact scheduler's side of an orphan ------------------------------------------


def test_the_orphan_listing_follows_the_d43_scope_rule() -> None:
    def with_policy(policy: ArtifactPolicy) -> ArtifactScheduler:
        return ArtifactScheduler(
            deps.db_engine, deps.credential_store, deps.provider_clients, {}, policy
        )

    off = with_policy(
        ArtifactPolicy(**{**POLICY.__dict__, "platform_incident_listing": False})
    )
    on = with_policy(POLICY)
    assert on.orphan_listing_permitted("global", None) is True
    assert off.orphan_listing_permitted("global", True) is False
    for scope in ("tenant", "user"):
        assert on.orphan_listing_permitted(scope, True) is True
        assert on.orphan_listing_permitted(scope, False) is False
        assert on.orphan_listing_permitted(scope, None) is False


def test_clean_orphan_deletes_only_this_installations_untracked_files() -> None:
    account = MistralStub()
    prefix = file_prefix(POLICY.deployment_id)
    untracked = account.add(f"{prefix}{uuid.uuid4()}", key="sk-orphan", age=60)
    tracked_name = f"{prefix}{uuid.uuid4()}"
    tracked = account.add(tracked_name, key="sk-orphan")
    foreign = account.add("m8ai-someone-else-x", key="sk-orphan")
    secret = ResolvedSecret(b"sk-orphan")

    with deps.db_engine.begin() as c:
        provider_id = factories.provider(
            c,
            provider_type=ProviderType.MISTRAL.value,
            base_url="http://api.provider.test",
        )
        ollama_id = factories.provider(c, provider_type="ollama", auth_type="none")
        credential_id = factories.credential(c, provider_id)
        world = {
            "provider_id": provider_id,
            "model_id": factories.model(c, provider_id),
            "profile_id": factories.profile(c),
            "credential_id": credential_id,
        }
        execution_id = factories.execution(c, world, ocr=True)
        factories.artifact(c, world, execution_id, gateway_file_name=tracked_name)
        rows = {
            row["id"]: row
            for row in c.execute(
                sa.select(ai_provider).where(
                    ai_provider.c.id.in_([provider_id, ollama_id])
                )
            ).mappings()
        }

    async def body() -> list[bool | None]:
        async with mistral(account) as factory:
            work = scheduler(factory)
            outcomes = [await work.clean_orphan(rows[ollama_id], secret)]
            account.delete_mode = "false"  # answered, but not deleted
            outcomes.append(await work.clean_orphan(rows[provider_id], secret))
            account.delete_mode = "proof"
            account.list_status = 500
            outcomes.append(await work.clean_orphan(rows[provider_id], secret))
            account.list_status = 200
            outcomes.append(await work.clean_orphan(rows[provider_id], secret))
            return outcomes

    assert asyncio.run(body()) == [None, False, False, True]
    assert untracked not in account.files
    assert tracked in account.files and foreign in account.files
