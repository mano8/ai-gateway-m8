"""
The ``fastapi-m8`` service-client guard over the gateway's own registry.

``fastapi-m8`` 4.6.0 (``T12``) ships ``build_service_client_guard``; the gateway
binds it to ``AI_SERVICE_CLIENTS`` with capability scopes (``T17``). These tests
prove the published guard works with the registry the gateway parses, that a
secret rotation with two digests loaded has no ``401`` window (``fastapi-m8``
4.7.0, ``T34c``), and that the shipped lock carries the releases the
requirement floors name.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from packaging.requirements import Requirement
from packaging.version import Version
from prometheus_client import REGISTRY

from ai_gateway import main
from ai_gateway.core.service_clients import execute_scope, parse_service_clients
from ai_sdk_m8.schemas import Capability
from conftest import bearer
from fastapi_m8 import (
    INTERNAL_CLIENT_HEADER,
    INTERNAL_TOKEN_HEADER,
    ConsumerCredential,
    build_service_client_guard,
)

REQUIREMENTS = Path(__file__).resolve().parent.parent / "ai_gateway"
WORKER_SECRET = "w" * 64
SERVICE_SECRET = "s" * 64


def _registry_json() -> str:
    def entry(client_id: str, secret: str, scopes: list[str]) -> dict[str, object]:
        encoded = ConsumerCredential.create(client_id, secret).encoded_secret
        return {"secret": encoded, "scopes": scopes}

    return json.dumps(
        {
            "media-worker": entry(
                "media-worker", WORKER_SECRET, [execute_scope(Capability.OCR)]
            ),
            "media-service": entry(
                "media-service", SERVICE_SECRET, [execute_scope(Capability.EMBEDDING)]
            ),
        }
    )


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    registry = parse_service_clients(_registry_json()).registry
    guard = build_service_client_guard(
        registry, required_scopes={execute_scope(Capability.OCR)}
    )
    app = FastAPI()

    @app.post("/v1/execute/ocr")
    def ocr(client_id: str = Depends(guard)) -> dict[str, str]:
        return {"client_id": client_id}

    with TestClient(app) as test_client:
        yield test_client


def _headers(client_id: str, secret: str) -> dict[str, str]:
    return {INTERNAL_CLIENT_HEADER: client_id, INTERNAL_TOKEN_HEADER: secret}


def test_a_scoped_client_is_authenticated(client: TestClient) -> None:
    response = client.post(
        "/v1/execute/ocr", headers=_headers("media-worker", WORKER_SECRET)
    )
    assert response.status_code == 200
    assert response.json() == {"client_id": "media-worker"}


def test_missing_headers_are_refused(client: TestClient) -> None:
    assert client.post("/v1/execute/ocr").status_code == 401


def test_a_user_jwt_alone_is_refused(client: TestClient) -> None:
    assert client.post("/v1/execute/ocr", headers=bearer("writer")).status_code == 401


def test_unknown_client_and_wrong_secret_are_indistinguishable(
    client: TestClient,
) -> None:
    unknown = client.post("/v1/execute/ocr", headers=_headers("nobody", WORKER_SECRET))
    wrong = client.post("/v1/execute/ocr", headers=_headers("media-worker", "x" * 64))
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()
    assert WORKER_SECRET not in unknown.text
    assert "x" * 64 not in wrong.text


def test_an_authenticated_client_without_the_scope_is_forbidden(
    client: TestClient,
) -> None:
    response = client.post(
        "/v1/execute/ocr", headers=_headers("media-service", SERVICE_SECRET)
    )
    assert response.status_code == 403
    assert SERVICE_SECRET not in response.text


# --- T34c: a rotation overlap has no 401 window ------------------------------

OLD_SECRET = "o" * 64
NEW_SECRET = "n" * 64


def _rotation_app(*secrets: str) -> FastAPI:
    """A gateway route over a registry whose worker holds ``secrets``' digests."""
    encoded = [
        ConsumerCredential.create("media-worker", secret).encoded_secret
        for secret in secrets
    ]
    clients = parse_service_clients(
        json.dumps(
            {
                "media-worker": {
                    "secret": encoded if len(encoded) > 1 else encoded[0],
                    "scopes": [execute_scope(Capability.OCR)],
                }
            }
        )
    )
    guard = build_service_client_guard(
        clients.registry, required_scopes={execute_scope(Capability.OCR)}
    )
    app = FastAPI()

    @app.post("/v1/execute/ocr")
    def ocr(client_id: str = Depends(guard)) -> dict[str, str]:
        return {"client_id": client_id}

    return app


def _status(app: FastAPI, secret: str) -> int:
    with TestClient(app) as test_client:
        return test_client.post(
            "/v1/execute/ocr", headers=_headers("media-worker", secret)
        ).status_code


def test_both_digests_loaded_authenticate_the_old_and_the_new_secret() -> None:
    """Every call with the old or the new secret authenticates during the overlap."""
    overlap = _rotation_app(OLD_SECRET, NEW_SECRET)
    with TestClient(overlap) as test_client:
        for _ in range(3):
            for secret in (OLD_SECRET, NEW_SECRET):
                response = test_client.post(
                    "/v1/execute/ocr", headers=_headers("media-worker", secret)
                )
                assert response.status_code == 200
                assert response.json() == {"client_id": "media-worker"}
        wrong = test_client.post(
            "/v1/execute/ocr", headers=_headers("media-worker", "x" * 64)
        )
        assert wrong.status_code == 401


def test_a_rotation_has_no_401_window() -> None:
    """
    The runbook's steps in order; the client switches secret while both load.

    Step 1 is the old registry, step 2 adds the new digest beside the old one,
    the client then switches, and step 3 removes the old digest. The secret
    the client sends authenticates at every step.
    """
    steps = [
        (_rotation_app(OLD_SECRET), [OLD_SECRET]),
        (_rotation_app(OLD_SECRET, NEW_SECRET), [OLD_SECRET, NEW_SECRET]),
        (_rotation_app(NEW_SECRET), [NEW_SECRET]),
    ]
    for app, sent in steps:
        assert [_status(app, secret) for secret in sent] == [200] * len(sent)
    retired = steps[-1][0]
    assert _status(retired, OLD_SECRET) == 401


def test_start_up_counts_the_clients_mid_rotation(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The gauge is a count only; the client ids go to the log, not a label."""
    overlap = ConsumerCredential.create("media-worker", OLD_SECRET).encoded_secret
    rotated = ConsumerCredential.create("media-worker", NEW_SECRET).encoded_secret
    clients = parse_service_clients(
        json.dumps(
            {
                "media-worker": {"secret": [overlap, rotated], "scopes": []},
                "media-service": {"secret": overlap, "scopes": []},
            }
        )
    )
    monkeypatch.setattr(main, "settings", SimpleNamespace(service_clients=clients))
    with caplog.at_level(logging.WARNING, logger="ai_gateway.main"):
        asyncio.run(main.report_service_client_rotations())
    assert REGISTRY.get_sample_value("ai_service_clients_rotating") == 1.0
    assert "['media-worker'] hold two secret digests" in caplog.text
    assert OLD_SECRET not in caplog.text and NEW_SECRET not in caplog.text

    finished = parse_service_clients(
        json.dumps({"media-worker": {"secret": rotated, "scopes": []}})
    )
    monkeypatch.setattr(main, "settings", SimpleNamespace(service_clients=finished))
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ai_gateway.main"):
        asyncio.run(main.report_service_client_rotations())
    assert REGISTRY.get_sample_value("ai_service_clients_rotating") == 0.0
    assert caplog.text == ""


def _locked(name: str) -> Version:
    lock = (REQUIREMENTS / "requirements_prod.lock").read_text(encoding="utf-8")
    match = re.search(
        rf"^{re.escape(name)}(?:\[[^\]]*\])?==([^\s\\]+)", lock, re.MULTILINE
    )
    assert match, f"{name} is not pinned in requirements_prod.lock"
    return Version(match.group(1))


@pytest.mark.parametrize("name", ["fastapi-m8", "ai-sdk-m8"])
def test_the_lock_satisfies_the_platform_floor(name: str) -> None:
    lines = (REQUIREMENTS / "requirements_base.txt").read_text(encoding="utf-8")
    requirements = [
        Requirement(line)
        for line in lines.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    floor = next(r for r in requirements if r.name == name)
    assert _locked(name) in floor.specifier
