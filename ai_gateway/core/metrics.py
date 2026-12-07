"""
The gateway's Prometheus collectors (C-13), declared in one place.

Every label is a member of a closed vocabulary — a capability, a provider
type, a stored status, an error code, a backend, a scope type, a table name.
No collector is ever labelled with a user, tenant, client, filename, query,
model input or key material (S-11), and :func:`label_allowlist` is the
single list ``tests/test_metrics.py`` holds the whole registry to: a new
collector or label that is not named there fails the build.

Three collectors predate this module and live beside the code that feeds
them: ``ai_job_contexts_total`` (:mod:`~ai_gateway.core.job_context`),
``ai_reservations_settled_total`` (:mod:`~ai_gateway.execution.settlement`)
and ``ai_remote_artifacts`` (:mod:`~ai_gateway.execution.artifacts`).
"""

from __future__ import annotations

from typing import Final

from ai_sdk_m8.schemas.management import ProviderType, ScopeType
from prometheus_client import Counter, Gauge, Histogram

from fastapi_m8 import REGISTRY

from ai_gateway.providers.breaker import BreakerState

REQUESTS: Final = Counter(
    "ai_requests",
    "Execution requests by capability, provider type and outcome",
    ["capability", "provider_type", "status"],
    registry=REGISTRY,
)
REQUEST_SECONDS: Final = Histogram(
    "ai_request_duration_seconds",
    "Execution request duration",
    ["capability", "provider_type"],
    registry=REGISTRY,
)
PROVIDER_ERRORS: Final = Counter(
    "ai_provider_errors",
    "Provider failures by closed reason",
    ["provider_type", "reason"],
    registry=REGISTRY,
)
OCR_PAGES: Final = Counter(
    "ai_ocr_pages", "Pages the provider reported processing", registry=REGISTRY
)
EMBEDDING_INPUTS: Final = Counter(
    "ai_embedding_inputs", "Inputs embedded", registry=REGISTRY
)
TOKENS: Final = Counter(
    "ai_tokens",
    "Provider-reported tokens (recorded, not bounded)",
    ["direction"],
    registry=REGISTRY,
)
CREDENTIAL_RESOLUTION: Final = Counter(
    "ai_credential_resolution",
    "Credential material fetches for an execution",
    ["backend", "status"],
    registry=REGISTRY,
)
QUOTA_REJECTIONS: Final = Counter(
    "ai_quota_rejections", "Daily-budget refusals", ["scope_type"], registry=REGISTRY
)
BREAKER_STATE: Final = Gauge(
    "ai_breaker_state",
    "Last observed breaker state (0 closed, 1 half-open, 2 open)",
    ["provider_type"],
    registry=REGISTRY,
)
CREDENTIAL_THROTTLED: Final = Counter(
    "ai_credential_throttled",
    "Provider 429s that set a cooldown",
    ["provider_type"],
    registry=REGISTRY,
)
CREDENTIAL_AUTH_FAILURES: Final = Counter(
    "ai_credential_auth_failures",
    "Executions whose provider answered 401 or 403 to a credential (alert)",
    ["provider_type", "scope_type"],
    registry=REGISTRY,
)
# Both labels are closed, so every series starts at 0: ``increase()`` would
# not see the first refusal of a series that first appears at 1.
for _provider in ProviderType:
    for _scope in ScopeType:
        CREDENTIAL_AUTH_FAILURES.labels(
            provider_type=_provider.value, scope_type=_scope.value
        )
AUDIT_TABLE_BYTES: Final = Gauge(
    "ai_audit_table_bytes",
    "Total relation size of an audit table",
    ["table"],
    registry=REGISTRY,
)
SCHEDULER_LEASE_EPOCH: Final = Gauge(
    "ai_scheduler_lease_epoch",
    "Epoch of the scheduler lease this process saw",
    registry=REGISTRY,
)
CREDENTIAL_MATERIAL_LOST: Final = Counter(
    "ai_credential_material_lost",
    "Committed credential versions whose Vault KV path vanished (alert)",
    registry=REGISTRY,
)
VAULT_ORPHAN_PATHS: Final = Gauge(
    "ai_vault_orphan_paths",
    "Orphan Vault KV paths awaiting provider reconciliation, by closed state",
    ["state"],
    registry=REGISTRY,
)

SERVICE_CLIENTS_ROTATING: Final = Gauge(
    "ai_service_clients_rotating",
    "Service clients holding two secret digests (a rotation in progress, T34c)",
    registry=REGISTRY,
)

#: The destination changes and refusals that raise an alert (T34e).
DESTINATION_ALERT_EVENTS: Final = frozenset(
    {
        "external_provider_created",
        "external_provider_repointed",
        "global_binding_changed",
        "destination_refused",
    }
)
DESTINATION_ALERTS: Final = Counter(
    "ai_destination_alerts",
    "Superuser changes to where data may go, and refused destinations (alert)",
    ["event"],
    registry=REGISTRY,
)
EXTERNAL_PROVIDERS_UNLISTED: Final = Gauge(
    "ai_external_providers_unlisted",
    "Stored external providers whose host AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS "
    "no longer lists (alert)",
    registry=REGISTRY,
)

_BREAKER_LEVEL: Final = {
    BreakerState.CLOSED: 0,
    BreakerState.HALF_OPEN: 1,
    BreakerState.OPEN: 2,
}


def publish_breaker(provider_type: str, state: BreakerState) -> None:
    """Record ``state`` as the last one observed for ``provider_type``."""
    BREAKER_STATE.labels(provider_type=provider_type).set(_BREAKER_LEVEL[state])


def label_allowlist() -> dict[str, frozenset[str]]:
    """Every ``ai_`` metric family and the only labels it may carry."""
    return {
        "ai_requests": frozenset({"capability", "provider_type", "status"}),
        "ai_request_duration_seconds": frozenset({"capability", "provider_type"}),
        "ai_provider_errors": frozenset({"provider_type", "reason"}),
        "ai_ocr_pages": frozenset(),
        "ai_embedding_inputs": frozenset(),
        "ai_tokens": frozenset({"direction"}),
        "ai_credential_resolution": frozenset({"backend", "status"}),
        "ai_job_contexts": frozenset({"event"}),
        "ai_quota_rejections": frozenset({"scope_type"}),
        "ai_breaker_state": frozenset({"provider_type"}),
        "ai_remote_artifacts": frozenset({"status"}),
        "ai_credential_throttled": frozenset({"provider_type"}),
        "ai_credential_auth_failures": frozenset({"provider_type", "scope_type"}),
        "ai_audit_table_bytes": frozenset({"table"}),
        "ai_scheduler_lease_epoch": frozenset(),
        "ai_credential_material_lost": frozenset(),
        "ai_vault_orphan_paths": frozenset({"state"}),
        "ai_reservations_settled": frozenset({"outcome"}),
        "ai_service_clients_rotating": frozenset(),
        "ai_destination_alerts": frozenset({"event"}),
        "ai_external_providers_unlisted": frozenset(),
    }
