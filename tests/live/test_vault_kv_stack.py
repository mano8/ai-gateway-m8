"""
Live: the ``vault`` KV backend against the running ``vault_kv_m8`` stack (T24, T87).

Not part of the default run (``pytest.ini`` ignores ``tests/live``). Start the
stack, then, as a user that can read its ``secrets/`` directory (uid 1000 once
the stack has started) and run ``docker compose`` there::

    cd docker_compose/vault_kv_m8 && bash init.sh && docker compose up -d
    AI_GATEWAY_LIVE_STACK_DIR=docker_compose/vault_kv_m8 \\
        python -m pytest tests/live/test_vault_kv_stack.py -o addopts="" \\
        --confcutdir=tests/live -m live

Credentials are written through the public router. The protocol steps no
client can reach — a crash between the prepare and the commit, a write
delayed past its rollback — run inside the web service with its own store,
against the real Vault and database (``docker compose exec``), and the
reconciliation they need runs there with a zero grace instead of waiting
for the scheduler's. Vault-side changes (a path removed by hand, an orphan,
another installation's path) use the learning Vault's root token from the
``vault_bootstrap`` volume; policy checks log in with the gateway's own
AppRole. The material-loss test runs last: it leaves its credential
``reprovision_required``.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - fixed docker compose argv
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import httpx
import pytest

pytestmark = pytest.mark.live

STACK: Final = Path(os.environ.get("AI_GATEWAY_LIVE_STACK_DIR", "")).resolve()
PUBLIC: Final = os.environ.get("AI_GATEWAY_LIVE_PUBLIC_URL", "https://127.0.0.1:4431")
API: Final = os.environ.get("AI_GATEWAY_LIVE_API_URL", "http://127.0.0.1:18080")
CANARY: Final = f"sk-live-kv-canary-{uuid.uuid4().hex}"
ROTATED: Final = f"sk-live-kv-rotated-{uuid.uuid4().hex}"

#: Reads the root token from the learning Vault's bootstrap volume.
_ROOT_TOKEN: Final = (
    'export VAULT_TOKEN="$(grep -o \'"root_token": *"[^"]*"\' '
    '/vault/bootstrap/init.json | sed \'s/.*"\\([^"]*\\)"$/\\1/\')"; '
)
#: Logs in as the gateway's AppRole, from the ``vault_approle`` volume.
_APPROLE: Final = (
    "export VAULT_TOKEN=$(vault write -field=token auth/approle/login "
    "role_id=$(cat /vault/approle/role_id) "
    "secret_id=$(cat /vault/approle/secret_id)); "
)
#: Inside the web service: its store and a reconciler with no grace.
_PRELUDE: Final = """
import asyncio, json, uuid
import sqlalchemy as sa
from pydantic import SecretStr
from ai_gateway.core import deps
from ai_gateway.credentials.database import identity_of
from ai_gateway.credentials.kv_reconcile import KvReconciler
from ai_gateway.db_models.credentials import ai_credential

engine, store = deps.db_engine, deps.credential_store
work = KvReconciler(engine, store, grace_seconds=0, cleaner=deps.artifact_scheduler)


def identity(cid):
    with engine.connect() as c:
        row = c.execute(
            sa.select(ai_credential).where(ai_credential.c.id == uuid.UUID(cid))
        ).mappings().one()
    return identity_of(row)


def prepare(cid, secret):
    with engine.begin() as c:
        return store.prepare(c, identity(cid), SecretStr(secret))


def scan():
    return asyncio.run(work.reconcile()).summary()
"""


def _secret(name: str) -> str:
    return (STACK / "secrets" / name).read_text("utf-8").strip()


def _compose(*args: str, stdin: str | None = None, check: bool = True) -> str:
    result = subprocess.run(  # nosec B603 B607 - fixed argv, no shell
        ["docker", "compose", *args],
        cwd=STACK,
        input=stdin,
        capture_output=True,
        text=True,
        check=check,
        timeout=180,
    )
    return result.stdout + ("" if check else result.stderr)


def _vault(script: str, *, login: str = _ROOT_TOKEN, check: bool = True) -> str:
    return _compose(
        "run", "--rm", "-T", "--no-deps", "--entrypoint", "/bin/sh",
        "vault-init", "-c", login + script, check=check,
    )  # fmt: skip


def _kv_get(path: str) -> dict[str, Any] | None:
    out = _vault(f"vault kv get -format=json ai-kv/{path} || true")
    if not out.strip().startswith("{"):
        return None
    data: dict[str, Any] = json.loads(out)["data"]["data"]
    return data


def _kv_put(path: str, payload: dict[str, Any]) -> None:
    _vault(f"vault kv put -cas=0 ai-kv/{path} - <<'EOF'\n{json.dumps(payload)}\nEOF\n")


def _kv_forget(path: str) -> None:
    _vault(f"vault kv metadata delete ai-kv/{path}")


def _sql(statement: str) -> str:
    return _compose(
        "exec", "-T", "m8_db", "sh", "-c",
        "PGPASSWORD=$(cat /run/secrets/postgres_password) "
        "psql -U postgres -d ai_db -At",
        stdin=statement,
    ).strip()  # fmt: skip


def _gateway(script: str) -> Any:
    """Run ``script`` in the web service; its last stdout line, as JSON."""
    out = _compose("exec", "-T", "ai_gateway", "python", "-", stdin=_PRELUDE + script)
    return json.loads(out.strip().splitlines()[-1])


def _credential_store() -> dict[str, Any]:
    answer = httpx.get(
        f"{API}/ai/health/",
        headers={"X-Internal-Token": _secret("health_detail_credential")},
        timeout=15,
    )
    checks = {check["name"]: check for check in answer.json()["checks"]}
    store: dict[str, Any] = checks["credential_store"]
    return store


@pytest.fixture(scope="module")
def public() -> Iterator[httpx.Client]:
    if not (STACK / "secrets" / "stack_ca.pem").is_file():
        pytest.skip("AI_GATEWAY_LIVE_STACK_DIR names no initialised vault_kv_m8")
    with httpx.Client(
        base_url=PUBLIC, verify=str(STACK / "secrets" / "stack_ca.pem"), timeout=15
    ) as client:
        yield client


@pytest.fixture(scope="module")
def superuser(public: httpx.Client) -> dict[str, str]:
    answer = public.post(
        "/user/login/access-token",
        data={
            "username": "admin@example.com",
            "password": _secret("issuer_superuser_password"),
        },
    )
    answer.raise_for_status()
    return {"Authorization": f"Bearer {answer.json()['access_token']}"}


@pytest.fixture(scope="module")
def world(public: httpx.Client, superuser: dict[str, str]) -> dict[str, str]:
    """A provider and a user credential, rotated once, through the router."""
    provider = public.post(
        "/ai/v1/admin/providers",
        headers=superuser,
        json={
            "name": f"live-kv-{uuid.uuid4().hex[:8]}",
            "provider_type": "openai_compatible",
            "base_url": "https://api.example.com/v1",
            "auth_type": "bearer",
            "boundary": "external",
        },
    )
    assert provider.status_code == 201, provider.text
    created = public.post(
        "/ai/v1/me/credentials",
        headers=superuser,
        json={
            "provider_id": provider.json()["id"],
            "name": "live-kv-key",
            "secret": CANARY,
        },
    )
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    rotated = public.post(
        f"/ai/v1/me/credentials/{cid}:rotate",
        headers=superuser,
        json={"secret": ROTATED},
    )
    assert rotated.status_code == 200, rotated.text
    namespace = _gateway("print(json.dumps(store.namespace))")
    return {
        "provider_id": provider.json()["id"],
        "credential_id": cid,
        "namespace": namespace,
        "deployment_id": namespace.split("/", 1)[1],
    }


def _versions(cid: str) -> dict[int, list[str]]:
    rows = _sql(
        "SELECT version, coalesce(kv_path, ''), (ciphertext IS NULL)::text, "
        "coalesce(prepare_id, ''), (material_committed_at IS NOT NULL)::text, "
        "(aborted_at IS NOT NULL)::text, (material_lost_at IS NOT NULL)::text, "
        "(material_destroyed_at IS NOT NULL)::text "
        f"FROM ai_credential_version WHERE credential_id = '{uuid.UUID(cid)}' "
        "ORDER BY version;"
    )
    return {int(line.split("|")[0]): line.split("|")[1:] for line in rows.splitlines()}


def _credential(cid: str) -> list[str]:
    return _sql(
        "SELECT status, coalesce(current_version, 0), next_version FROM ai_credential "
        f"WHERE id = '{uuid.UUID(cid)}';"
    ).split("|")


# --- health and the stored layout ------------------------------------------------------


def test_health_reads_the_mount_config() -> None:
    store = _credential_store()
    assert store["status"] == "ok"
    assert store["meta"] == {"backend": "vault", "kv_mount": "ai-kv"}


def test_each_version_lives_at_its_own_path_and_ai_db_holds_the_locator(
    world: dict[str, str],
) -> None:
    cid = world["credential_id"]
    held = _versions(cid)
    assert set(held) == {1, 2}
    for version, secret in ((1, CANARY), (2, ROTATED)):
        path, no_ciphertext, prepare_id, committed, *_ = held[version]
        assert path == f"{world['namespace']}/{cid}/v{version}"
        assert no_ciphertext == "true" and committed == "true"
        payload = _kv_get(path)
        assert payload is not None
        assert payload["secret"] == secret and payload["prepare_id"] == prepare_id
        assert payload["deployment_id"] == world["deployment_id"]
        assert (payload["credential_id"], payload["version"]) == (cid, version)
    assert _credential(cid) == ["active", "2", "3"]
    dump = _compose(
        "exec", "-T", "m8_db", "sh", "-c",
        "PGPASSWORD=$(cat /run/secrets/postgres_password) pg_dump -U postgres ai_db",
    )  # fmt: skip
    assert CANARY not in dump and ROTATED not in dump
    assert f"{cid}/v2" in dump


def test_the_approle_writes_each_path_once_and_deletes_only_metadata(
    world: dict[str, str],
) -> None:
    path = f"ai-kv/{world['namespace']}/{world['credential_id']}/v1"
    out = _vault(
        f"vault kv put -cas=0 {path} secret=x; "
        f"vault kv put {path} secret=x; "
        f"vault kv delete {path}; "
        f"vault kv undelete -versions=1 {path}; "
        f"vault kv destroy -versions=1 {path}; "
        "vault kv put -cas=0 ai-kv/outside-the-prefix/x a=1; "
        "vault read ai-kv/config; true",
        login=_APPROLE,
        check=False,
    )
    assert out.count("permission denied") == 6
    assert "delete_version_after" in out and "0s" in out
    assert _kv_get(path.removeprefix("ai-kv/"))["secret"] == CANARY  # type: ignore[index]


# --- C-06 recovery against the real Vault ----------------------------------------------


def test_an_interrupted_replace_leaves_neither_path_nor_current_row(
    world: dict[str, str],
) -> None:
    cid = world["credential_id"]
    done = _gateway(
        f"""
p = prepare({cid!r}, "sk-live-interrupted-" + uuid.uuid4().hex)
store.write(p, SecretStr("unused"))  # the process dies before the commit
rolled = [[str(c), v] for c, v in work.recover()]
print(json.dumps({{"version": p.version, "path": p.kv_path, "rolled": rolled}}))
"""
    )
    assert [cid, done["version"]] in done["rolled"]
    assert _kv_get(done["path"]) is None
    held = _versions(cid)[done["version"]]
    assert held[3] == "false" and held[4] == "true"  # never committed, aborted
    assert _credential(cid)[:2] == ["active", "2"]


def test_a_write_delayed_past_its_rollback_is_a_stray_never_current(
    public: httpx.Client, superuser: dict[str, str], world: dict[str, str]
) -> None:
    cid = world["credential_id"]
    late = _gateway(
        f"""
p = prepare({cid!r}, "sk-live-late-" + uuid.uuid4().hex)
work.recover()  # rolled back while the write is in flight
store.write(p, SecretStr("sk-live-late"))  # ... which lands now
with engine.begin() as c:
    committed = store.commit(c, p)
print(json.dumps({{"version": p.version, "path": p.kv_path, "committed": committed is not None}}))
"""
    )
    assert late["committed"] is False
    assert _kv_get(late["path"]) is not None  # the stray is there
    rotated = public.post(
        f"/ai/v1/me/credentials/{cid}:rotate",
        headers=superuser,
        json={"secret": f"sk-live-next-{uuid.uuid4().hex}"},
    )
    assert rotated.status_code == 200, rotated.text
    current = rotated.json()["current_version"]
    assert current > late["version"]
    summary = _gateway("print(json.dumps(scan()))")
    assert summary["complete"] is True and summary["stray_deleted"] >= 1
    assert _kv_get(late["path"]) is None
    assert _credential(cid)[1] == str(current)


# --- the namespace: orphans, other installations ---------------------------------------


def test_an_orphan_path_is_never_deleted_outright(world: dict[str, str]) -> None:
    orphan = str(uuid.uuid4())
    path = f"{world['namespace']}/{orphan}/v1"
    _kv_put(
        path,
        {
            "deployment_id": world["deployment_id"],
            "credential_id": orphan,
            "version": 1,
            "prepare_id": "0" * 32,
            "provider_id": world["provider_id"],
            "scope_type": "user",
            "tenant_id": None,
            "owner_user_id": str(uuid.uuid4()),
            "endpoint_fingerprint": "0" * 64,  # not the provider the database holds
            "secret": "sk-live-orphan",
        },
    )
    try:
        summary = _gateway("print(json.dumps(scan()))")
        assert summary["orphan_manual"] >= 1
        assert _kv_get(path) is not None  # reported, never deleted, never used
    finally:
        _kv_forget(path)


def test_another_installations_paths_are_untouched(world: dict[str, str]) -> None:
    theirs = f"ai-gateway/{uuid.uuid4()}/{uuid.uuid4()}/v1"
    _kv_put(theirs, {"secret": "sk-live-theirs"})
    try:
        summary = _gateway("print(json.dumps(scan()))")
        assert summary["complete"] is True
        assert _kv_get(theirs) == {"secret": "sk-live-theirs"}
    finally:
        _kv_forget(theirs)


def test_restore_reconcile_vault_is_one_settled_operator_pass() -> None:
    out = _compose(
        "exec", "-T", "ai_gateway", "python", "-m", "ai_gateway.restore",
        "reconcile", "--vault",
    )  # fmt: skip
    summary = json.loads(out.strip().splitlines()[-1])
    assert summary["complete"] is True and summary["settled"] is True
    assert (
        _sql(
            "SELECT count(*) FROM ai_admin_audit WHERE action = 'restore.vault_reconcile';"
        )
        != "0"
    )


# --- D-43 material loss (last: it breaks the credential) --------------------------------


def test_a_path_removed_by_hand_marks_the_material_lost(world: dict[str, str]) -> None:
    cid = world["credential_id"]
    current = int(_credential(cid)[1])
    _kv_forget(f"{world['namespace']}/{cid}/v{current}")
    summary = _gateway("print(json.dumps(scan()))")
    assert summary["material_lost"] == 1
    held = _versions(cid)[current]
    assert (held[5], held[6]) == ("true", "false")  # lost, never destroyed
    assert _credential(cid)[0] == "reprovision_required"
    assert (
        _sql(
            "SELECT count(*) FROM ai_credential_audit "
            f"WHERE action = 'credential.material_lost' AND credential_id = '{cid}';"
        )
        == "1"
    )
