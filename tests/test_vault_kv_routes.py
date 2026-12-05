"""
Credential writes through the app on the ``vault`` backend (T24, C-06).

The routes run the controller's three steps — the checks and the prepared
version in one committed transaction, the KV write with none open, the
commit and the audit row in a second — against :class:`StubKv`. Every other
rule of the T20 matrix is the backend-independent controller's, proven in
``test_credentials.py``.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from pydantic import SecretStr

from ai_gateway import main
from ai_gateway.app.routes import credentials as credential_routes
from ai_gateway.controllers.credentials import FOREIGN_RESTARTS
from ai_gateway.core import deps
from ai_gateway.credentials.kv import VaultKvCredentialStore
from ai_gateway.credentials.kv_reconcile import KvReconciler
from ai_gateway.db_models.audit import ai_credential_audit
from ai_gateway.db_models.credential_version import ai_credential_version
from ai_gateway.db_models.credentials import ai_credential
from fastapi_m8 import render_metrics
from kv_stub import (
    StubKv,
    age_versions,
    as_superuser,
    credential_row,
    kv_store,
    versions,
)
from test_credentials import (
    ADMIN_A,
    PREFIX,
    SU,
    TENANT_A_BASE,
    create,
    created,
    provider,
    verb,
)

pytestmark = pytest.mark.usefixtures("clean_db")

CANARY = "sk-kv-route-canary-" + "Vx5" * 12


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    with TestClient(main.app) as test_client:
        yield test_client


@pytest.fixture
def stub() -> StubKv:
    return StubKv()


@pytest.fixture
def store(stub: StubKv, monkeypatch: pytest.MonkeyPatch) -> VaultKvCredentialStore:
    built = kv_store(stub)
    monkeypatch.setattr(credential_routes, "credential_store", built)
    return built


def code(response: Any) -> str:
    return str(response.json()["code"])


def path(store: VaultKvCredentialStore, credential_id: str, version: int) -> str:
    return store.path(uuid.UUID(credential_id), version)


def foreign(stub: StubKv, store: VaultKvCredentialStore, at: str) -> None:
    stub.paths[at] = {"deployment_id": store.deployment_id, "prepare_id": "e" * 32}


def test_create_and_rotate_run_the_three_steps(
    client: TestClient, stub: StubKv, store: VaultKvCredentialStore
) -> None:
    p = provider(client)
    body = created(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)
    cid = body["id"]
    assert (body["status"], body["current_version"]) == ("active", 1)
    assert stub.paths[path(store, cid, 1)]["secret"] == CANARY
    rotated = verb(
        client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY + "-2"}
    )
    assert rotated.status_code == 200 and rotated.json()["current_version"] == 2
    row = credential_row(uuid.UUID(cid))
    assert (row["secret_backend"], row["next_version"]) == ("vault", 3)
    with deps.db_engine.connect() as c:
        actions = list(
            c.execute(
                sa.select(ai_credential_audit.c.action).order_by(
                    ai_credential_audit.c.id
                )
            ).scalars()
        )
    assert actions == ["credential.create", "credential.rotate"]
    with store.resolve_for_execution(uuid.UUID(cid), 2) as secret:
        assert secret.reveal() == CANARY + "-2"
    same = verb(client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY})
    assert same.status_code == 200  # its own retired key is no duplicate
    twin = create(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)
    assert twin.status_code == 409  # the scope already holds it


def test_foreign_material_burns_its_version_and_the_write_moves_on(
    client: TestClient, stub: StubKv, store: VaultKvCredentialStore
) -> None:
    p = provider(client)
    cid = created(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)["id"]
    foreign(stub, store, path(store, cid, 2))  # a path that survived a restore
    rotated = verb(
        client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY + "-2"}
    )
    assert rotated.status_code == 200 and rotated.json()["current_version"] == 3
    rows = versions(uuid.UUID(cid))
    assert rows[2]["aborted_at"] is not None and rows[3]["material_committed_at"]
    assert stub.paths[path(store, cid, 2)]["prepare_id"] == "e" * 32  # never adopted


def test_foreign_material_at_every_try_is_unavailable(
    client: TestClient, stub: StubKv, store: VaultKvCredentialStore
) -> None:
    p = provider(client)
    cid = created(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)["id"]
    for version in range(2, 2 + FOREIGN_RESTARTS):
        foreign(stub, store, path(store, cid, version))
    refused = verb(
        client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY + "-2"}
    )
    assert refused.status_code == 503 and code(refused) == "credential_unavailable"
    rows = versions(uuid.UUID(cid))
    assert all(rows[v]["aborted_at"] for v in range(2, 2 + FOREIGN_RESTARTS))
    last = rows[2 + FOREIGN_RESTARTS]
    assert last["aborted_at"] is None and last["material_committed_at"] is None
    assert credential_row(uuid.UUID(cid))["current_version"] == 1
    in_flight = verb(
        client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY + "-3"}
    )
    assert in_flight.status_code == 409  # one write in flight per credential


def test_a_create_whose_write_fails_is_rolled_back_by_the_scheduler(
    client: TestClient, stub: StubKv, store: VaultKvCredentialStore
) -> None:
    p = provider(client)
    stub.down = True
    refused = create(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)
    assert refused.status_code == 503 and code(refused) == "credential_unavailable"
    with deps.db_engine.connect() as c:
        (cid,) = c.execute(sa.select(ai_credential.c.id)).scalars()
    assert credential_row(cid)["status"] == "provisioning"
    stub.down = False
    age_versions(cid)
    work = KvReconciler(deps.db_engine, store, grace_seconds=300, cleaner=None)
    assert work.recover() == [(cid, 1)]
    assert credential_row(cid)["status"] == "deleted"


def test_a_commit_overtaken_by_the_rollback_is_unavailable(
    client: TestClient,
    stub: StubKv,
    store: VaultKvCredentialStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    p = provider(client)
    cid = created(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY)["id"]
    real = store.write

    def slow(prepared: Any, secret: SecretStr) -> None:
        real(prepared, secret)
        as_superuser(  # the scheduler rolled it back while the write was slow
            sa.update(ai_credential_version)
            .where(
                ai_credential_version.c.credential_id == uuid.UUID(cid),
                ai_credential_version.c.version == prepared.version,
            )
            .values(aborted_at=sa.func.now())
        )

    monkeypatch.setattr(store, "write", slow)
    refused = verb(
        client, TENANT_A_BASE, cid, "rotate", ADMIN_A, json={"secret": CANARY + "-2"}
    )
    assert refused.status_code == 503
    assert credential_row(uuid.UUID(cid))["current_version"] == 1


def test_the_canary_never_leaves_the_kv_store(
    client: TestClient,
    stub: StubKv,
    store: VaultKvCredentialStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    p = provider(client)
    texts = [create(client, TENANT_A_BASE, ADMIN_A, p, secret=CANARY).text]
    cid = json.loads(texts[0])["id"]
    texts += [
        verb(
            client,
            TENANT_A_BASE,
            cid,
            "rotate",
            ADMIN_A,
            json={"secret": CANARY + "-2"},
        ).text,
        client.get(f"{TENANT_A_BASE}/credentials/{cid}", headers=ADMIN_A).text,
        client.delete(f"{TENANT_A_BASE}/credentials/{cid}", headers=ADMIN_A).text,
        client.get(f"{PREFIX}/admin/credentials", headers=SU).text,
        render_metrics()[0].decode(),
        caplog.text,
    ]
    with deps.db_engine.connect() as c:
        for table in (ai_credential, ai_credential_audit, ai_credential_version):
            texts += [
                json.dumps(dict(row), default=str)
                for row in c.execute(sa.select(table)).mappings()
            ]
    joined = "\n".join(texts)
    assert CANARY not in joined and CANARY[:-4] not in joined
    assert stub.paths[path(store, cid, 1)]["secret"] == CANARY  # Vault holds it
