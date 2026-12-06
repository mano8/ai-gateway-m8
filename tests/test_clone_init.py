"""
``clone-init``: a copied database becomes a new installation (``T34d``).

The test database plays the copy: it records the source's installation and
holds the source's credentials, artifacts and in-flight state. The command
runs as the schema owner with a new ``AI_DEPLOYMENT_ID``. The §6.2 row is
the acceptance: a clone that shares the Vault mount sees and deletes nothing
outside its own namespace, starts with every copied credential
``reprovision_required`` and no copied material, and refuses to finish while
its KEK fingerprint or receipt ``kid`` equals the source's. A context minted
for the source is ``context_invalid`` on the clone, and the clone's sweeper
never deletes a provider file of the source.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from ai_sdk_m8.schemas import AiErrorCode, Capability
from ai_sdk_m8.schemas.management import ScopeType
from ai_sdk_m8.signed import derive_kid, public_key_from_seed
from fastapi.testclient import TestClient
from pydantic import SecretStr

from ai_gateway import main as app_main
from ai_gateway import prestart
from ai_gateway.app.routes import credentials as credential_routes
from ai_gateway.clone_init import CloneRefused, CloneRequest, clone_init
from ai_gateway.core import deps
from ai_gateway.core.config import settings
from ai_gateway.core.errors import GatewayError
from ai_gateway.core.job_context import InstallationAudience, JobContextVerifier
from ai_gateway.core.keyfiles import KeyMaterial
from ai_gateway.credentials.clone import source_kek_fingerprints
from ai_gateway.credentials.database import DatabaseCredentialStore
from ai_gateway.credentials.fingerprints import FingerprintKeys
from ai_gateway.credentials.kek import LocalKekProvider
from ai_gateway.credentials.kv import VaultKvCredentialStore
from ai_gateway.credentials.kv_reconcile import KvReconciler
from ai_gateway.credentials.vault import VaultKv
from ai_gateway.db_models.accounting import (
    ai_client_occupancy,
    ai_execution,
    ai_job_context_use,
    ai_spool_capacity,
)
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.audit import ai_admin_audit, ai_credential_audit
from ai_gateway.db_models.credential_version import ai_credential_version
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.installation import (
    ai_installation,
    ai_restore_state,
    ai_scheduler_lease,
)
from ai_gateway.db_models.registry import ai_profile_binding
from ai_gateway.execution.artifact_jobs import ArtifactPolicy
from ai_gateway.execution.artifacts import file_prefix
from ai_gateway.installation import (
    CloneKeys,
    InstallationError,
    check_clone_keys,
    kek_label,
)
from ai_gateway.installation import main as installation_main
from conftest import MEDIA_SERVICE
from execution_world import make_binding, make_credential, rotate
from job_contexts import mint
from kv_stub import (
    FINGERPRINT_KEY,
    StubKv,
    age_versions,
    as_superuser,
    kv_store,
    prepare,
    vault_credential,
    written,
)
from mistral_stub import MistralStub
from ocr_world import BLOB, POLICY, dispatch, mistral, mistral_world, scheduler
from test_credentials import GLOBAL_BASE, SU, _ok, verb
from test_vault_transit import StubVault, access, transit_store
import factories
import pg_harness as pg

pytestmark = pytest.mark.usefixtures("clean_db")

_V, _C, _A, _E = (
    ai_credential_version,
    ai_credential,
    ai_provider_remote_artifact,
    ai_execution,
)

SOURCE = settings.AI_DEPLOYMENT_ID
CLONE = uuid.UUID("3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f")

#: The clone's own KEK and receipt key; the source's are the suite's.
CLONE_KEK = KeyMaterial(secrets.token_bytes(32), Path("/run/secrets/kek-clone"))
CLONE_KID = derive_kid(public_key_from_seed(b"\x07" * 32))
SOURCE_KID = derive_kid(public_key_from_seed(b"\x05" * 32))
CLONE_KEYS = CloneKeys(
    frozenset({kek_label("local", None, CLONE_KEK.version("kek"))}), CLONE_KID
)
#: The suite's KEK, which wrapped every copied envelope.
SOURCE_KEK = kek_label("local", None, deps.credential_store.kek_version or "")


def request(
    confirm: str | None = str(SOURCE),
    *,
    deployment_id: uuid.UUID = CLONE,
    keys: CloneKeys = CLONE_KEYS,
    source_kid: str | None = SOURCE_KID,
) -> CloneRequest:
    return CloneRequest(deployment_id, confirm, source_kid, keys)


@pytest.fixture
def owner() -> Iterator[sa.Engine]:
    engine = pg.owner_engine()
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def source_installation(owner: sa.Engine) -> Iterator[None]:
    """The kept single-row tables are the source's again after each test."""
    yield
    with owner.begin() as c:
        c.execute(sa.delete(ai_installation))
        c.execute(sa.insert(ai_installation).values(id=1, deployment_id=SOURCE))
        c.execute(
            sa.update(ai_restore_state).values(
                {col.name: None for col in ai_restore_state.columns if col.name != "id"}
            )
        )
        c.execute(sa.update(ai_spool_capacity).values(reserved_bytes=0))


def installation() -> dict[str, Any]:
    with deps.db_engine.connect() as c:
        return dict(c.execute(sa.select(ai_installation)).mappings().one())


def rows(table: sa.Table) -> list[dict[str, Any]]:
    with deps.db_engine.connect() as c:
        return [dict(row) for row in c.execute(sa.select(table)).mappings()]


def by_id(table: sa.Table) -> dict[Any, dict[str, Any]]:
    return {row["id"]: row for row in rows(table)}


def actions(table: sa.Table, action: str) -> list[dict[str, Any]]:
    with deps.db_engine.connect() as c:
        return list(
            c.execute(sa.select(table.c.metadata).where(table.c.action == action))
            .scalars()
            .all()
        )


def snapshot() -> list[Any]:
    tables = (
        _V,
        _C,
        _A,
        _E,
        ai_job_context_use,
        ai_scheduler_lease,
        ai_restore_state,
        ai_spool_capacity,
        ai_client_occupancy,
        ai_installation,
    )
    return [sorted(rows(table), key=repr) for table in tables]


# --- the source's state, as the copy holds it ------------------------------------------


def _credentials() -> dict[str, Any]:
    """
    ``live``: active, version 1, bound. ``rotated``: version 1 retired (with an
    upload artifact), version 2 current. ``disabled``. ``provisioning``: a
    prepared, uncommitted version only. ``deleted``: its version already lost,
    with an artifact still ``pending_delete``.
    """
    provider_id = factories_tx(factories.provider)
    live = make_credential(provider_id, secret="sk-live")
    rotated = make_credential(provider_id, secret="sk-r1")
    rotate(rotated, "sk-r2")
    disabled = make_credential(provider_id, secret="sk-off")
    with deps.db_engine.begin() as c:
        model_id = factories.model(c, provider_id)
        profile_id = factories.profile(c)
        c.execute(sa.update(_C).where(_C.c.id == disabled).values(status="disabled"))
        provisioning = uuid.uuid4()
        c.execute(
            sa.insert(_C).values(
                id=provisioning,
                scope_type="global",
                provider_id=provider_id,
                name="key",
                status="provisioning",
                secret_backend="database",
                next_version=2,
            )
        )
        factories.version(c, provisioning, 1, committed=False)
    deleted = make_credential(provider_id, secret="sk-gone")
    make_binding(profile_id, model_id, live)
    world = {
        "provider_id": provider_id,
        "model_id": model_id,
        "profile_id": profile_id,
        "credential_id": live,
    }
    return {
        **world,
        **_artifacts(world, rotated, deleted),
        "live": live,
        "rotated": rotated,
        "disabled": disabled,
        "provisioning": provisioning,
        "deleted": deleted,
    }


def _artifacts(
    world: dict[str, Any], rotated: uuid.UUID, deleted: uuid.UUID
) -> dict[str, uuid.UUID]:
    """An upload on ``rotated``'s retired version; ``deleted``'s, lost, pending."""
    with deps.db_engine.begin() as c:
        execution_id = factories.execution(c, world, ocr=True)
        retired_upload = factories.artifact(
            c, world, execution_id, credential_id=rotated, credential_version=1
        )
        gone_upload = factories.artifact(
            c, world, execution_id, credential_id=deleted, credential_version=1
        )
    as_superuser(
        sa.update(_C)
        .where(_C.c.id == deleted)
        .values(status="deleted", deleted_at=sa.func.now()),
        sa.update(_V)
        .where(_V.c.credential_id == deleted)
        .values(material_lost_at=sa.func.now()),
        sa.update(_A)
        .where(_A.c.id == gone_upload)
        .values(status="pending_delete", remote_artifact_id="file-gone"),
        sa.delete(_E).where(_E.c.id == execution_id),
    )
    return {"retired_upload": retired_upload, "gone_upload": gone_upload}


def factories_tx(make: Any) -> Any:
    with deps.db_engine.begin() as c:
        return make(c)


def _in_flight(world: dict[str, Any]) -> dict[str, uuid.UUID]:
    """One row per in-flight status, a terminal spool still held, and the rest."""
    now = datetime.now(UTC)
    with deps.db_engine.begin() as c:
        pending = factories.execution(c, world)
        receiving = factories.execution(c, world, ocr=True)
        spooled = factories.execution(c, world, ocr=True)
        factories.set_status(
            c,
            spooled,
            "spooled",
            spool_expires_at=now + timedelta(minutes=5),
            spool_file_created=True,
            ocr_options={},
        )
        dispatching = factories.execution(c, world)
        factories.set_status(
            c,
            dispatching,
            "dispatching",
            dispatched_at=now,
            dispatch_deadline_at=now + timedelta(minutes=1),
            first_byte_sent_at=now,
        )
        cleaning = factories.execution(c, world, ocr=True)
        factories.set_status(
            c,
            cleaning,
            "abandoned",
            occupancy_released_at=now,
            cleanup_pending=True,
            spool_file_created=True,
        )
        # The counter drifted above the four live rows: a recount fixes it.
        c.execute(
            sa.insert(ai_client_occupancy).values(client_id="media-service", occupied=7)
        )
        c.execute(sa.update(ai_spool_capacity).values(reserved_bytes=3 * 4096))
    _source_state(now)
    return {
        "pending": pending,
        "receiving": receiving,
        "spooled": spooled,
        "dispatching": dispatching,
        "cleaning": cleaning,
    }


def _source_state(now: datetime) -> None:
    """The source's context rows, an expired lease and a held restore."""
    with deps.db_engine.begin() as c:
        for _ in range(2):
            c.execute(
                sa.insert(ai_job_context_use).values(
                    iss="media-service",
                    jti=str(uuid.uuid4()),
                    max_uses=1,
                    exp=now + timedelta(minutes=5),
                )
            )
        c.execute(
            sa.insert(ai_scheduler_lease).values(
                job="credentials",
                holder="source-scheduler",
                holder_token="t" * 32,
                epoch=5,
                lease_until=now - timedelta(seconds=1),
                last_success_at=now,
            )
        )
        c.execute(
            sa.update(ai_restore_state).values(
                detected_at=now, hold_until=now, budget_hold_until=now
            )
        )


EXPECTED = {
    "versions_aborted": 1,
    "versions_lost": 4,
    "versions_cleared": 6,
    "artifacts_parked": 2,
    "credentials_reprovision_required": 3,
    "credentials_deleted": 1,
    "executions_abandoned": 3,
    "executions_charged_uncertain": 1,
    "spools_released": 3,
    "spool_bytes_released": 3 * 4096,
    "job_contexts_cleared": 2,
    "restore_state_cleared": 1,
    "scheduler_leases_released": 1,
}


# --- the command, end to end ------------------------------------------------------------


def _refusals_change_nothing(owner: sa.Engine) -> None:
    before = snapshot()
    cases: list[tuple[CloneRequest, str]] = [
        (request(deployment_id=SOURCE), "needs a new id"),
        (request(None), "--confirm-source"),
        (request(str(CLONE)), "--confirm-source"),
        (request(keys=CloneKeys(frozenset({SOURCE_KEK}), CLONE_KID)), "KEK is the"),
        (request(keys=CloneKeys(frozenset(), SOURCE_KID)), "receipt kid"),
    ]
    for asked, why in cases:
        for dry_run in (False, True):
            with pytest.raises(CloneRefused, match=why):
                clone_init(owner, asked, dry_run=dry_run)
    (expired,) = (row["lease_until"] for row in rows(ai_scheduler_lease))
    with deps.db_engine.begin() as c:
        c.execute(
            sa.update(ai_scheduler_lease).values(
                lease_until=sa.func.now() + timedelta(seconds=60)
            )
        )
    with pytest.raises(CloneRefused, match="lease is live"):
        clone_init(owner, request())
    with deps.db_engine.begin() as c:
        c.execute(sa.update(ai_scheduler_lease).values(lease_until=expired))
    assert snapshot() == before


def _no_copied_material(world: dict[str, Any]) -> None:
    versions = {(row["credential_id"], row["version"]): row for row in rows(_V)}
    material = ("ciphertext", "wrapped_dek", "wrap_nonce", "kek_key_id", "fingerprint")
    assert all(row[column] is None for row in versions.values() for column in material)
    for key in ((world["live"], 1), (world["rotated"], 1), (world["rotated"], 2)):
        assert versions[key]["material_lost_at"] is not None
        assert versions[key]["material_destroyed_at"] is None
    assert versions[(world["provisioning"], 1)]["aborted_at"] is not None
    statuses = {row["id"]: row["status"] for row in rows(_C)}
    assert statuses == {
        world["live"]: "reprovision_required",
        world["rotated"]: "reprovision_required",
        world["disabled"]: "reprovision_required",
        world["provisioning"]: "deleted",
        world["deleted"]: "deleted",
    }
    (binding,) = rows(ai_profile_binding)
    assert binding["status"] == "credential_unavailable"
    artifacts = by_id(_A)
    for artifact_id in (world["retired_upload"], world["gone_upload"]):
        row = artifacts[artifact_id]
        assert (row["status"], row["status_reason"]) == (
            "manual_cleanup_required",
            "material_lost",
        )


def _no_in_flight_state(flight: dict[str, uuid.UUID]) -> None:
    executions = by_id(_E)
    assert {name: executions[flight[name]]["status"] for name in flight} == {
        "pending": "abandoned",
        "receiving": "abandoned",
        "spooled": "abandoned",
        "dispatching": "charged_uncertain",
        "cleaning": "abandoned",
    }
    assert all(
        row["occupancy_released_at"] is not None
        and not row["cleanup_pending"]
        and row["spool_bytes_reserved"] is None
        for row in executions.values()
    )
    assert executions[flight["pending"]]["error_class"] == "context_invalid"
    assert [row["occupied"] for row in rows(ai_client_occupancy)] == [0]
    assert [row["reserved_bytes"] for row in rows(ai_spool_capacity)] == [0]
    assert rows(ai_job_context_use) == []
    (lease,) = rows(ai_scheduler_lease)
    assert (lease["holder"], lease["holder_token"], lease["last_success_at"]) == (
        None,
        None,
        None,
    )
    assert lease["epoch"] == 5  # never moves back
    (restore,) = rows(ai_restore_state)
    assert {key for key, value in restore.items() if value is not None} == {"id"}


def _the_run_is_recorded() -> None:
    recorded = installation()
    assert recorded["deployment_id"] == CLONE
    assert recorded["cloned_from"] == SOURCE
    assert recorded["source_kek_fingerprint"] == f"local:kek-0,{SOURCE_KEK}"
    assert recorded["source_receipt_kid"] == SOURCE_KID
    (admin,) = actions(ai_admin_audit, "installation.clone_init")
    assert admin == {
        "cloned_from": str(SOURCE),
        "deployment_id": str(CLONE),
        "source_kek_fingerprint": ["local:kek-0", SOURCE_KEK],
        "source_receipt_kid": SOURCE_KID,
        **EXPECTED,
    }
    lost = actions(ai_credential_audit, "credential.material_lost")
    assert len(lost) == 4 and {m["reason"] for m in lost} == {"clone_init"}
    reset = actions(ai_credential_audit, "credential.clone_init")
    assert sorted(m["status"]["after"] for m in reset) == [
        "deleted",
        "reprovision_required",
    ]


def test_a_copy_becomes_a_new_installation(owner: sa.Engine) -> None:
    world = _credentials()
    flight = _in_flight(world)
    _refusals_change_nothing(owner)

    before = snapshot()
    assert clone_init(owner, request(), dry_run=True) == EXPECTED
    assert snapshot() == before

    assert clone_init(owner, request()) == EXPECTED
    _no_copied_material(world)
    _no_in_flight_state(flight)
    _the_run_is_recorded()

    # Finished: the recorded id is the clone's now, so a second run is refused.
    with pytest.raises(CloneRefused, match="needs a new id"):
        clone_init(owner, request(str(CLONE)))
    # The id it was cloned from is never taken back.
    with pytest.raises(CloneRefused, match="itself cloned from"):
        clone_init(owner, request(str(CLONE), deployment_id=SOURCE))


def test_an_empty_database_records_nothing_to_clone(owner: sa.Engine) -> None:
    with owner.begin() as c:
        c.execute(sa.delete(ai_installation))
    with pytest.raises(CloneRefused, match="no installation"):
        clone_init(owner, request())


# --- the clone's start ------------------------------------------------------------------


def test_the_clone_starts_only_after_clone_init_and_on_its_own_keys(
    owner: sa.Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider_id = factories_tx(factories.provider)
    credential_id = make_credential(provider_id, secret="sk-copied")
    monkeypatch.setattr(settings, "AI_DEPLOYMENT_ID", CLONE)
    assert prestart.main() == 1  # the recorded id is still the source's

    clone_init(owner, request())
    # Configured with the source's KEK: refused at every start.
    assert prestart.main() == 1
    with pytest.raises(InstallationError, match="KEK is the source's"):
        asyncio.run(app_main.check_installation_identity())

    clone_store = DatabaseCredentialStore(
        deps.db_engine,
        LocalKekProvider(CLONE_KEK),
        FingerprintKeys(FINGERPRINT_KEY),
        resolve_timeout_seconds=2,
    )
    monkeypatch.setattr(
        CloneKeys, "configured", classmethod(lambda _cls, _settings: CLONE_KEYS)
    )
    monkeypatch.setattr(deps, "credential_store", clone_store)
    monkeypatch.setattr(app_main, "credential_store", clone_store)
    monkeypatch.setattr(credential_routes, "credential_store", clone_store)
    assert prestart.main() == 0

    # The owner re-enters the key: the credential is usable again.
    with TestClient(app_main.app) as client:
        rotated = _ok(
            verb(
                client,
                GLOBAL_BASE,
                str(credential_id),
                "rotate",
                SU,
                json={"secret": "sk-clone"},
            )
        )
    assert (rotated["status"], rotated["current_version"]) == ("active", 2)
    with clone_store.resolve_for_execution(credential_id, 2) as secret:
        assert secret.reveal() == "sk-clone"
    with pytest.raises(GatewayError) as copied:
        with clone_store.resolve_for_execution(credential_id, 1):
            pass  # pragma: no cover
    assert copied.value.code is AiErrorCode.CREDENTIAL_UNAVAILABLE


def test_check_clone_keys(owner: sa.Engine) -> None:
    check_clone_keys(deps.db_engine, CloneKeys(frozenset({SOURCE_KEK}), SOURCE_KID))
    clone_init(owner, request())
    check_clone_keys(deps.db_engine, CLONE_KEYS)
    check_clone_keys(deps.db_engine, CloneKeys(frozenset(), None))
    with pytest.raises(InstallationError, match="receipt kid"):
        check_clone_keys(deps.db_engine, CloneKeys(frozenset(), SOURCE_KID))


def test_a_context_minted_for_the_source_is_invalid_on_the_clone(
    owner: sa.Engine,
) -> None:
    clone_init(owner, request())
    verifier = JobContextVerifier(
        settings.service_clients,
        audience=InstallationAudience(lambda: deps.db_engine),
        max_ttl_seconds=900,
        skew_seconds=5,
        dispatch_ttl_seconds=30,
    )
    with pytest.raises(GatewayError) as refused:
        verifier.verify(
            mint(), presenter=MEDIA_SERVICE.client_id, capability=Capability.EMBEDDING
        )
    assert refused.value.code is AiErrorCode.CONTEXT_INVALID
    accepted = verifier.verify(
        mint(aud=f"ai-gateway/{CLONE}"),
        presenter=MEDIA_SERVICE.client_id,
        capability=Capability.EMBEDDING,
    )
    assert accepted.payload.aud == f"ai-gateway/{CLONE}"


# --- Vault: the clone stays inside its own namespace ------------------------------------


def test_a_clone_sharing_the_vault_mount_touches_nothing_of_the_source(
    owner: sa.Engine,
) -> None:
    stub = StubKv()
    source_store = kv_store(stub)
    committed = vault_credential(ScopeType.GLOBAL)
    written(source_store, committed, "sk-kv-source")
    in_flight = vault_credential(ScopeType.GLOBAL)
    prepared = prepare(source_store, in_flight, "sk-kv-prepared")
    source_store.write(prepared, SecretStr("sk-kv-prepared"))
    for identity in (committed, in_flight):
        age_versions(identity.credential_id)
    source_paths = dict(stub.paths)
    assert len(source_paths) == 2

    vault_keys = CloneKeys(frozenset(), CLONE_KID)
    counts = clone_init(owner, request(keys=vault_keys))
    assert (counts["versions_lost"], counts["versions_aborted"]) == (1, 1)
    assert installation()["source_kek_fingerprint"] is None

    clone_store = VaultKvCredentialStore(
        deps.db_engine,
        VaultKv(access(stub, "token_file"), mount=stub.mount),
        FingerprintKeys(FINGERPRINT_KEY),
        deployment_id=str(CLONE),
        path_prefix=stub.prefix,
        resolve_timeout_seconds=2,
    )
    stub.calls.clear()
    work = KvReconciler(deps.db_engine, clone_store, grace_seconds=0, cleaner=None)
    summary = asyncio.run(work.run())
    assert summary["recovered"] == 0 and summary["destroyed"] == 0
    assert stub.paths == source_paths
    assert stub.kv_calls("DELETE") == []
    namespace = f"{stub.prefix}/{CLONE}"
    assert all(namespace in call or call == "config" for call in stub.kv_calls())
    with pytest.raises(GatewayError):
        with clone_store.resolve_for_cleanup(committed.credential_id, 1):
            pass  # pragma: no cover
    statuses = {row["id"]: row["status"] for row in rows(_C)}
    assert statuses == {
        committed.credential_id: "reprovision_required",
        in_flight.credential_id: "deleted",
    }


# --- provider files: the clone's sweeper never deletes the source's ---------------------


def test_the_clones_sweeper_never_deletes_a_provider_file_of_the_source(
    owner: sa.Engine,
) -> None:
    stub = MistralStub(delete_mode="500")
    w = mistral_world()
    source_file = f"{file_prefix(str(SOURCE))}old"
    stub.add(source_file, age=7200)

    async def go() -> list[Any]:
        async with mistral(stub) as factory:
            await dispatch(factory, w, BLOB)  # the source's upload, not yet deleted
            deletes = len(stub.requests("DELETE"))
            clone_init(owner, request())
            # The clone's operator re-enters the platform key on the same account.
            rotate(w["credential_id"], "sk-old")
            with deps.db_engine.begin() as c:
                c.execute(
                    sa.update(_C)
                    .where(_C.c.id == w["credential_id"])
                    .values(status="active")
                )
            stub.delete_mode = "proof"
            policy = ArtifactPolicy(**{**POLICY.__dict__, "deployment_id": str(CLONE)})
            work = scheduler(factory, policy)
            work.expire_uploads()
            work.retire_active()
            moved = [
                await work.delete_pending(),
                await work.resolve_unknown(),
                await work.revisit_parked(),
                await work.sweep(),
            ]
            assert len(stub.requests("DELETE")) == deletes
            return moved

    assert asyncio.run(go()) == [[], [], [], []]
    (row,) = rows(_A)
    assert (row["status"], row["status_reason"]) == (
        "manual_cleanup_required",
        "material_lost",
    )
    assert source_file in stub.held()
    assert row["gateway_file_name"] in stub.held()


# --- vault_transit: the transit key is the fingerprint ----------------------------------


def test_a_clone_on_the_sources_transit_key_is_refused(owner: sa.Engine) -> None:
    store = transit_store(StubVault())
    identity = vault_credential(ScopeType.GLOBAL)
    with deps.db_engine.begin() as c:
        store.store(c, identity, SecretStr("sk-transit"))
    with deps.db_engine.connect() as c:
        (label,) = source_kek_fingerprints(c)
    assert label.startswith("vault_transit:")
    transit = SimpleNamespace(
        AI_CREDENTIAL_STORAGE_BACKEND="database",
        AI_CREDENTIAL_KEK_PROVIDER="vault_transit",
        AI_VAULT_TRANSIT_KEY=label.removeprefix("vault_transit:"),
        receipt_kid=None,
        AI_EXECUTION_RECEIPT_KID=CLONE_KID,
    )
    same = CloneKeys.configured(transit)  # type: ignore[arg-type]
    with pytest.raises(CloneRefused, match="new transit key"):
        clone_init(owner, request(keys=same))
    transit.AI_VAULT_TRANSIT_KEY = "ai-gateway-clone"
    other = CloneKeys.configured(transit)  # type: ignore[arg-type]
    assert clone_init(owner, request(keys=other), dry_run=True)["versions_lost"] == 1


def test_the_configured_keys() -> None:
    previous = KeyMaterial(secrets.token_bytes(32), Path("/run/secrets/kek-old"))
    local = SimpleNamespace(
        AI_CREDENTIAL_STORAGE_BACKEND="database",
        AI_CREDENTIAL_KEK_PROVIDER="local",
        kek=CLONE_KEK,
        previous_keks=(previous,),
        receipt_kid=None,
        AI_EXECUTION_RECEIPT_KID=CLONE_KID,
    )
    keys = CloneKeys.configured(local)  # type: ignore[arg-type]
    assert keys.kek == {
        f"local:{CLONE_KEK.version('kek')}",
        f"local:{previous.version('kek')}",
    }
    assert keys.receipt_kid == CLONE_KID
    local.kek, local.previous_keks, local.receipt_kid = None, (), SOURCE_KID
    assert CloneKeys.configured(local) == CloneKeys(frozenset(), SOURCE_KID)  # type: ignore[arg-type]
    vault = SimpleNamespace(
        AI_CREDENTIAL_STORAGE_BACKEND="vault",
        receipt_kid=None,
        AI_EXECUTION_RECEIPT_KID=None,
    )
    assert CloneKeys.configured(vault) == CloneKeys(frozenset(), None)  # type: ignore[arg-type]
    suite = CloneKeys.configured(settings)
    assert suite.kek == {SOURCE_KEK} and suite.receipt_kid == settings.receipt_kid


# --- the command line -------------------------------------------------------------------


def test_the_command(
    owner: sa.Engine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(deps.engine, "_engine", owner)
    monkeypatch.setattr(settings, "AI_DEPLOYMENT_ID", CLONE)
    clone = ["clone-init", "--confirm-source", str(SOURCE)]
    assert installation_main([]) == 2
    assert installation_main(["--help"]) == 0
    assert installation_main([*clone, "--source-receipt-kid", "short"]) == 2
    assert installation_main([*clone[:2], "--source-receipt-kid", "none"]) == 2
    capsys.readouterr()
    refused = ["clone-init", "--confirm-source", str(CLONE)]
    assert installation_main([*refused, "--source-receipt-kid", "none"]) == 1
    assert capsys.readouterr().out == ""

    assert installation_main([*clone, "--source-receipt-kid", "none", "--dry-run"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["dry_run"] is True and installation()["deployment_id"] == SOURCE

    assert installation_main([*clone, "--source-receipt-kid", SOURCE_KID]) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is False
    recorded = installation()
    assert (recorded["deployment_id"], recorded["source_receipt_kid"]) == (
        CLONE,
        SOURCE_KID,
    )
    # init now verifies the clone's id, and ai-migrate passes again.
    assert installation_main(["init"]) == 0
