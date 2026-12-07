"""
Recovery from a lost KEK generation or transit key version (``T34b``).

A KEK generation that version rows still need is removed, and every start
is refused. ``python -m ai_gateway.credentials material-lost`` then refuses
while the scheduler lease is held, for a generation the configured KEK
covers, and without the confirmation. Once it has run, the replicas start.
The affected credentials are ``reprovision_required`` and their artifacts
are parked. Unaffected credentials are untouched. An owner who re-enters a
key makes the credential usable again, and a second run changes nothing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from pydantic import SecretStr

from ai_gateway import main, prestart
from ai_gateway.core import deps
from ai_gateway.core.config import settings
from ai_gateway.core.keyfiles import KeyMaterial
from ai_gateway.core.metrics import CREDENTIAL_MATERIAL_LOST
from ai_gateway.credentials import __main__ as cli
from ai_gateway.credentials.database import DatabaseCredentialStore, KeyCoverageError
from ai_gateway.credentials.fingerprints import FingerprintKeys
from ai_gateway.credentials.kek import LocalKekProvider
from ai_gateway.credentials.kek_loss import LossRefused, LostGeneration, declare_lost
from ai_gateway.db_models.audit import ai_admin_audit, ai_credential_audit
from ai_gateway.db_models.credential_version import ai_credential_version
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.installation import ai_scheduler_lease
from test_credential_store import provisioning_credential
from test_credentials import GLOBAL_BASE, SU, _ok, created, provider, verb
from test_vault_kv_reconcile import artifact_on, artifact_rows
from test_vault_transit import StubVault, transit_store

pytestmark = pytest.mark.usefixtures("clean_db")

_V, _C = ai_credential_version, ai_credential

#: The KEK generation the deployment loses: never configured in this suite.
LOST = KeyMaterial(secrets.token_bytes(32), Path("/run/secrets/kek-lost"))
LOST_GENERATION = LOST.version("kek")

SECRETS = {name: f"sk-{name}-" + secrets.token_hex(16) for name in "abcdef"}


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    with TestClient(main.app) as test_client:
        yield test_client


def confirm() -> list[str]:
    return ["--confirm", str(settings.AI_DEPLOYMENT_ID)]


def lost_command(*extra: str) -> int:
    return cli.main(["material-lost", "--kek-generation", LOST_GENERATION, *extra])


def under_lost_kek(
    monkeypatch: pytest.MonkeyPatch, client: TestClient, provider_id: str, name: str
) -> dict[str, Any]:
    """A credential created through the API while the lost KEK was configured."""
    with monkeypatch.context() as patch:
        patch.setattr(deps.credential_store, "_kek", LocalKekProvider(LOST))
        return created(
            client, GLOBAL_BASE, SU, provider_id, secret=SECRETS[name], name=name
        )


def versions() -> dict[tuple[str, int], dict[str, Any]]:
    with deps.db_engine.connect() as c:
        rows = c.execute(sa.select(_V)).mappings().all()
    return {(str(row["credential_id"]), row["version"]): dict(row) for row in rows}


def credential(credential_id: str) -> dict[str, Any]:
    with deps.db_engine.connect() as c:
        row = c.execute(sa.select(_C).where(_C.c.id == uuid.UUID(credential_id)))
        return dict(row.mappings().one())


def audits(table: sa.Table, action: str) -> list[dict[str, Any]]:
    with deps.db_engine.connect() as c:
        return list(
            c.execute(sa.select(table.c.metadata).where(table.c.action == action))
            .scalars()
            .all()
        )


def resolves(credential_id: str, version: int) -> str:
    store = deps.credential_store
    with store.resolve_for_execution(uuid.UUID(credential_id), version) as secret:
        return secret.reveal()


def boot_refused() -> bool:
    try:
        asyncio.run(main.check_credential_keys())
    except KeyCoverageError:
        assert prestart.main() == 1
        return True
    assert prestart.main() == 0
    return False


def output(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    printed: dict[str, Any] = json.loads(capsys.readouterr().out.splitlines()[-1])
    return printed


# --- the recovery, end to end ----------------------------------------------------------


def _world(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> dict[str, dict[str, Any]]:
    """
    ``lost``: its only version under the lost KEK, with an upload artifact.
    ``retired``: version 1 under the lost KEK, rotated to version 2 since.
    ``kept``: never under the lost KEK.
    """
    provider_id = provider(client)
    lost = under_lost_kek(monkeypatch, client, provider_id, "a")
    retired = under_lost_kek(monkeypatch, client, provider_id, "b")
    _ok(
        verb(
            client,
            GLOBAL_BASE,
            retired["id"],
            "rotate",
            SU,
            json={"secret": SECRETS["c"]},
        )
    )
    kept = created(client, GLOBAL_BASE, SU, provider_id, secret=SECRETS["d"], name="d")
    identity = SimpleNamespace(
        provider_id=uuid.UUID(provider_id), credential_id=uuid.UUID(lost["id"])
    )
    lost["artifact"] = artifact_on(identity, "uploading")
    return {"lost": lost, "retired": retired, "kept": kept}


def _refusals_change_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    before = versions()
    assert lost_command() == 1  # no confirmation
    assert lost_command("--confirm", str(uuid.uuid4())) == 1
    with deps.db_engine.begin() as c:
        c.execute(
            sa.insert(ai_scheduler_lease).values(
                job="credentials",
                holder_token="t",
                lease_until=sa.func.now() + sa.text("interval '60 seconds'"),
            )
        )
    assert lost_command(*confirm()) == 1  # a scheduler still runs
    with deps.db_engine.begin() as c:
        c.execute(sa.update(ai_scheduler_lease).values(lease_until=sa.func.now()))
    covered = deps.credential_store.kek_version
    assert covered is not None
    assert cli.main(["material-lost", "--kek-generation", covered, *confirm()]) == 1
    assert cli.main(["material-lost", "--kek-generation", "kek-none", *confirm()]) == 1
    assert capsys.readouterr().out == ""
    assert versions() == before
    assert audits(ai_credential_audit, "credential.material_lost") == []


EXPECTED = {
    "versions_lost": 2,
    "credentials_affected": 2,
    "credentials_reprovision_required": 1,
    "artifacts_parked": 1,
}


def _only_the_lost_versions_changed(
    world: dict[str, dict[str, Any]], before: dict[tuple[str, int], dict[str, Any]]
) -> None:
    lost, retired, kept = world["lost"], world["retired"], world["kept"]
    after = versions()
    for key in ((lost["id"], 1), (retired["id"], 1)):
        assert after[key]["material_lost_at"] is not None
        assert after[key]["material_destroyed_at"] is None
    for key in ((retired["id"], 2), (kept["id"], 1)):
        assert after[key] == before[key]
    assert credential(lost["id"])["status"] == "reprovision_required"
    assert credential(retired["id"])["status"] == "active"
    assert credential(kept["id"])["status"] == "active"
    parked = artifact_rows()[lost["artifact"]]
    assert (parked["status"], parked["status_reason"]) == (
        "manual_cleanup_required",
        "material_lost",
    )
    assert resolves(retired["id"], 2) == SECRETS["c"]
    assert resolves(kept["id"], 1) == SECRETS["d"]


def _the_run_is_audited() -> None:
    marks = audits(ai_credential_audit, "credential.material_lost")
    assert sorted(m["version"] for m in marks) == [1, 1]
    assert {m["reason"] for m in marks} == {"kek_lost"}
    assert audits(ai_admin_audit, "credentials.material_lost") == [
        {
            "kek_provider": "local",
            "kek_key_version": LOST_GENERATION,
            "reason": "kek_lost",
            **EXPECTED,
        }
    ]


def _the_owner_re_enters_the_key(client: TestClient, credential_id: str) -> None:
    rotate = {"secret": SECRETS["e"]}
    revived = _ok(verb(client, GLOBAL_BASE, credential_id, "rotate", SU, json=rotate))
    assert (revived["status"], revived["current_version"]) == ("active", 2)
    assert resolves(credential_id, 2) == SECRETS["e"]


def test_a_lost_kek_generation_is_recovered_by_the_command(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    world = _world(monkeypatch, client)
    assert boot_refused()
    _refusals_change_nothing(capsys)

    before = versions()
    assert lost_command(*confirm(), "--dry-run") == 0
    assert output(capsys) == {"dry_run": True, **EXPECTED}
    assert versions() == before and boot_refused()

    alerts = CREDENTIAL_MATERIAL_LOST._value.get()
    with caplog.at_level(logging.WARNING):
        assert lost_command(*confirm()) == 0
    assert output(capsys) == {"dry_run": False, **EXPECTED}
    assert CREDENTIAL_MATERIAL_LOST._value.get() == alerts + 2
    assert caplog.text.count("credential_material_lost") == 2
    assert not boot_refused()
    _only_the_lost_versions_changed(world, before)
    _the_run_is_audited()
    # Lost rows need no key: neither the start nor a rotation check counts them.
    assert cli.main(["rewrap", "--verify"]) == 0
    _the_owner_re_enters_the_key(client, world["lost"]["id"])

    # A second run changes nothing.
    settled = versions()
    capsys.readouterr()
    assert lost_command(*confirm()) == 0
    assert output(capsys) == {"dry_run": False, **{name: 0 for name in EXPECTED}}
    assert versions() == settled
    assert len(audits(ai_credential_audit, "credential.material_lost")) == 2


def test_a_dry_run_also_takes_every_refusal(capsys: pytest.CaptureFixture[str]) -> None:
    assert lost_command("--dry-run") == 1
    assert lost_command(*confirm(), "--dry-run") == 1  # unknown: no row at all
    assert capsys.readouterr().out == ""


def test_the_database_must_record_this_installation() -> None:
    other = uuid.uuid4()
    store = deps.credential_store
    assert isinstance(store, DatabaseCredentialStore)
    with pytest.raises(LossRefused, match="recorded in the database"):
        declare_lost(
            deps.db_engine,
            store,
            LostGeneration.local(LOST_GENERATION),
            confirm=str(other),
            deployment_id=other,
        )


def test_the_vault_kv_backend_has_no_kek(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deps, "credential_store", object())
    assert lost_command(*confirm()) == 2


def test_a_transit_version_is_never_zero() -> None:
    with pytest.raises(SystemExit):
        cli.main(["material-lost", "--transit-version", "0", *confirm()])


# --- vault_transit ----------------------------------------------------------------------


def _stored(store: DatabaseCredentialStore, secret: str) -> uuid.UUID:
    identity = provisioning_credential()
    with deps.db_engine.begin() as connection:
        store.store(connection, identity, SecretStr(secret))
    return identity.credential_id


def test_a_lost_transit_key_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = StubVault()
    store = transit_store(vault)
    monkeypatch.setattr(deps, "credential_store", store)
    old = _stored(store, SECRETS["a"])
    transit = ["material-lost", "--transit-version", "1", *confirm()]

    assert cli.main(transit) == 1  # Vault still decrypts version 1: not lost
    vault.down = True
    assert cli.main(transit) == 1  # an outage proves nothing
    vault.down = False

    vault.rotate()
    new = _stored(store, SECRETS["b"])
    del vault.versions[1]  # Vault lost key version 1
    with deps.db_engine.connect() as c:
        assert store.generations(c).kek == {"transit-v1": 1, "transit-v2": 1}
    assert cli.main(transit) == 0
    assert output(capsys)["versions_lost"] == 1
    rows = versions()
    assert rows[(str(old), 1)]["material_lost_at"] is not None
    assert rows[(str(new), 1)]["material_lost_at"] is None
    with deps.db_engine.connect() as c:
        assert store.generations(c).kek == {"transit-v2": 1}
        store.check_coverage(c)
    assert cli.main(transit) == 0  # no live row is left to try: nothing changes
    assert output(capsys)["versions_lost"] == 0


def test_a_local_generation_is_not_covered_by_a_transit_replica() -> None:
    local = DatabaseCredentialStore(
        deps.db_engine,
        LocalKekProvider(LOST),
        FingerprintKeys(KeyMaterial(secrets.token_bytes(32), Path("/run/secrets/fp"))),
        resolve_timeout_seconds=2,
    )
    lost = _stored(local, SECRETS["f"])
    counts = declare_lost(
        deps.db_engine,
        transit_store(StubVault()),
        LostGeneration.local(LOST_GENERATION),
        confirm=str(settings.AI_DEPLOYMENT_ID),
        deployment_id=settings.AI_DEPLOYMENT_ID,
    )
    assert counts["versions_lost"] == 1
    assert versions()[(str(lost), 1)]["material_lost_at"] is not None
