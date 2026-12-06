"""
Remote provider artifacts (D-43): the scheduler's jobs.

The handler's transitions and the shared compare-and-set helpers live in
:mod:`ai_gateway.execution.artifacts`; this module holds every
scheduler-owned transition. Each one can carry the scheduler's fence
(``T33a``), and the jobs that reach a provider per row also take a per-item
claim (:class:`ItemClaim`, D-42).

**Scheduler** (:class:`ArtifactScheduler`): (c) aged ``uploading`` rows; (g)
``active`` rows of terminal executions or past their deadline plus the
visibility grace — never a file a call may still read; (h)/(i) deletion with
retries and backoff until a proof, then ``manual_cleanup_required`` after
``AI_REMOTE_ARTIFACT_MAX_DELETE_ATTEMPTS`` or
``AI_REMOTE_ARTIFACT_MAX_PENDING_HOURS``; (d)/(e)/(f) incident listings for
``uploading_unknown_id`` rows — under a platform credential when
``AI_REMOTE_ARTIFACT_PLATFORM_INCIDENT_LISTING`` permits, under a tenant's or
a user's only with its ``incident_listing_consent``, otherwise
``listing_not_permitted`` once the grace passed; (j) a later proof for a
parked row, re-attempted after ``provider_expires_at`` and then daily, or the
audited ``accept-residual``; (k) late discovery of an ``absence_unproven``
file; the periodic sweep of platform credentials only (no safe server-side
filter is documented), deleting an untracked file of this deployment's
prefix once older than the total deadline plus the grace.

Cleanup uses the **recorded** credential version only (``resolve_for_cleanup``)
against the frozen endpoint, whatever the provider's, model's or
credential's state. A ``404``, a negative listing or a passed
``provider_expires_at`` is never a proof.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import (
    ProviderType,
    RemoteArtifactStatus,
)
from prometheus_client import Gauge

from fastapi_m8 import REGISTRY
from sqlalchemy import Engine, RowMapping

from ai_gateway.controllers.audit import Actor, audited_transaction
from ai_gateway.core.errors import GatewayError
from ai_gateway.credentials.store import CredentialStore, ResolvedSecret
from ai_gateway.db_models._common import TERMINAL_STATUSES
from ai_gateway.db_models.accounting import ai_execution
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.registry import ai_provider
from ai_gateway.providers.base import OcrAdapter, ProviderAdapter
from ai_gateway.providers.errors import ProviderFailure
from ai_gateway.providers.http import (
    ClientFactory,
    Deadline,
    ProviderEndpoint,
)

from .artifacts import _cas, _close, _iso, _park

logger = logging.getLogger(__name__)

_A = ai_provider_remote_artifact
_E = ai_execution
_S = RemoteArtifactStatus

#: Rows one scheduler pass handles per job.
BATCH: Final = 50

#: Deletion backoff: 30 s doubling, at most an hour; a parked row daily.
BACKOFF_BASE_SECONDS: Final = 30
BACKOFF_MAX_SECONDS: Final = 3600
PARKED_RETRY: Final = timedelta(days=1)

#: The wait between two incident listings of one unresolved upload.
RELIST: Final = timedelta(seconds=BACKOFF_BASE_SECONDS)

#: ``ai_remote_artifacts{status}`` (C-13); an alert watches the manual status.
REMOTE_ARTIFACTS = Gauge(
    "ai_remote_artifacts",
    "Provider-side temporary files by status",
    ["status"],
    registry=REGISTRY,
)


@dataclass(frozen=True)
class ArtifactPolicy:
    """The D-43 settings the scheduler applies."""

    deployment_id: str
    visibility_grace_seconds: int
    negative_listings: int
    max_delete_attempts: int
    max_pending_hours: int
    platform_incident_listing: bool
    platform_sweep_enabled: bool
    total_deadline_seconds: int
    timeout_seconds: float

    @classmethod
    def from_settings(cls, settings: object) -> ArtifactPolicy:
        """From gateway ``Settings``."""

        def get(name: str) -> object:
            return getattr(settings, name)

        return cls(
            deployment_id=str(get("deployment_id")),
            visibility_grace_seconds=int(
                str(get("AI_REMOTE_ARTIFACT_VISIBILITY_GRACE_SECONDS"))
            ),
            negative_listings=int(str(get("AI_REMOTE_ARTIFACT_NEGATIVE_LISTINGS"))),
            max_delete_attempts=int(str(get("AI_REMOTE_ARTIFACT_MAX_DELETE_ATTEMPTS"))),
            max_pending_hours=int(str(get("AI_REMOTE_ARTIFACT_MAX_PENDING_HOURS"))),
            platform_incident_listing=bool(
                get("AI_REMOTE_ARTIFACT_PLATFORM_INCIDENT_LISTING")
            ),
            platform_sweep_enabled=bool(
                get("AI_REMOTE_ARTIFACT_PLATFORM_SWEEP_ENABLED")
            ),
            total_deadline_seconds=int(str(get("AI_PROVIDER_TOTAL_DEADLINE_SECONDS"))),
            timeout_seconds=float(str(get("AI_PROVIDER_TIMEOUT_SECONDS"))),
        )


class ItemClaim(Protocol):
    """The scheduler's per-item claim on a row (D-42; ``scheduler.lease.Lease``)."""

    def claimable(self, table: sa.Table) -> sa.ColumnElement[bool]:
        """No other leader's live claim holds the row, and the lease is live."""

    def claim_values(self) -> dict[str, object]:
        """``claim_epoch``, ``claim_holder_token`` and ``claim_until``."""

    def held(self, table: sa.Table) -> sa.ColumnElement[bool]:
        """This leader's live claim on the row, and the live lease."""


#: A row another leader holds: the pass leaves it alone.
_TAKEN: Final = sa.false()


def backoff(attempts: int, retry_after: int | None = None) -> timedelta:
    """The wait before the next deletion attempt; a 429's cooldown is a floor."""
    seconds = min(BACKOFF_BASE_SECONDS * 2 ** max(0, attempts - 1), BACKOFF_MAX_SECONDS)
    return timedelta(seconds=max(seconds, retry_after or 0))


class ArtifactCleanup:
    """
    The scheduler's D-43 cleanup: aged uploads, retired files and deletion.

    Also the primitives that reach a provider under the recorded credential
    version; :class:`~ai_gateway.execution.artifact_scheduler.ArtifactScheduler`
    adds the incident listings, the parked rows and the periodic sweep.
    """

    def __init__(
        self,
        engine: Engine,
        store: CredentialStore,
        clients: ClientFactory,
        adapters: Mapping[ProviderType, ProviderAdapter],
        policy: ArtifactPolicy,
    ) -> None:
        self._engine = engine
        self._store = store
        self._clients = clients
        self._adapters = adapters
        self._policy = policy

    @property
    def _grace(self) -> timedelta:
        return timedelta(seconds=self._policy.visibility_grace_seconds)

    def _bulk(
        self,
        expected: _S,
        due: sa.ColumnElement[bool],
        fence: sa.ColumnElement[bool] | None,
        **values: object,
    ) -> list[UUID]:
        where = sa.and_(_A.c.status == expected.value, due)
        if fence is not None:
            where = sa.and_(where, fence)
        with self._engine.begin() as connection:
            rows = connection.execute(
                sa.update(_A).where(where).values(**values).returning(_A.c.id)
            )
            return [row[0] for row in rows]

    def expire_uploads(self, fence: sa.ColumnElement[bool] | None = None) -> list[UUID]:
        """(c) ``uploading`` past its deadline plus the grace: no handler can finish it."""
        due = _A.c.upload_deadline_at + self._grace < sa.func.now()
        return self._bulk(
            _S.UPLOADING, due, fence, status=_S.UPLOADING_UNKNOWN_ID.value
        )

    def retire_active(self, fence: sa.ColumnElement[bool] | None = None) -> list[UUID]:
        """(g) ``active`` files no call can still read → ``pending_delete``."""
        terminal = sa.exists().where(
            _E.c.id == _A.c.execution_id,
            _E.c.status.in_([s.value for s in TERMINAL_STATUSES]),
        )
        due = sa.or_(terminal, _A.c.upload_deadline_at + self._grace < sa.func.now())
        return self._bulk(
            _S.ACTIVE,
            due,
            fence,
            status=_S.PENDING_DELETE.value,
            next_attempt_at=sa.func.now(),
        )

    def _claim(
        self,
        row: RowMapping,
        fence: sa.ColumnElement[bool] | None,
        claim: ItemClaim | None,
    ) -> sa.ColumnElement[bool] | None:
        """
        Claim ``row`` before any provider call; the fence its later CASes carry.

        Without a claim the job's own fence is returned unchanged. With one,
        a row another leader holds yields :data:`_TAKEN` and is skipped.
        """
        if claim is None:
            return fence
        if not _cas(
            self._engine,
            row["id"],
            _S(row["status"]),
            claim.claimable(_A),
            **claim.claim_values(),
        ):
            return _TAKEN
        return claim.held(_A)

    # --- reaching the provider under the recorded version -----------------------

    def _rows(
        self, status: _S, *, where: sa.ColumnElement[bool] | None = None
    ) -> list[RowMapping]:
        """The due rows of ``status``, oldest first, one batch."""
        a, c, p = _A, ai_credential, ai_provider
        statement = (
            sa.select(
                a,
                c.c.scope_type,
                c.c.incident_listing_consent,
                p.c.provider_type,
                p.c.base_url,
                p.c.boundary,
                p.c.auth_type,
                p.c.auth_header_name,
            )
            .join(c, c.c.id == a.c.credential_id)
            .join(p, p.c.id == a.c.provider_id)
            .where(
                a.c.status == status.value,
                sa.or_(
                    a.c.next_attempt_at.is_(None), a.c.next_attempt_at <= sa.func.now()
                ),
            )
            .order_by(a.c.created_at)
            .limit(BATCH)
        )
        if where is not None:
            statement = statement.where(where)
        with self._engine.connect() as connection:
            return list(connection.execute(statement).mappings())

    def _adapter(self, row: RowMapping) -> OcrAdapter | None:
        adapter = self._adapters.get(ProviderType(row["provider_type"]))
        return adapter if hasattr(adapter, "delete_file") else None  # type: ignore[return-value]

    def _endpoint(self, row: RowMapping) -> ProviderEndpoint:
        return ProviderEndpoint.from_row({**row, "id": row["provider_id"]})

    def _secret(
        self, stack: ExitStack, credential_id: UUID, version: int
    ) -> ResolvedSecret:
        return stack.enter_context(
            self._store.resolve_for_cleanup(credential_id, version)
        )

    async def _delete(self, row: RowMapping, adapter: OcrAdapter) -> bool:
        """One deletion attempt under the recorded version; ``True`` on proof."""
        with ExitStack() as stack:
            secret = await asyncio.to_thread(
                self._secret, stack, row["credential_id"], row["credential_version"]
            )
            async with self._clients.client(self._endpoint(row)) as client:
                return await adapter.delete_file(
                    client,
                    secret,
                    Deadline.after(self._policy.timeout_seconds),
                    row["remote_artifact_id"],
                )

    async def _list(
        self, row: RowMapping, adapter: OcrAdapter, name: str
    ) -> tuple[list[str], bool]:
        """The remote ids filed under ``name``, and whether the listing completed."""
        with ExitStack() as stack:
            secret = await asyncio.to_thread(
                self._secret, stack, row["credential_id"], row["credential_version"]
            )
            async with self._clients.client(self._endpoint(row)) as client:
                listing = await adapter.list_files(
                    client, secret, Deadline.after(self._policy.timeout_seconds), name
                )
        ids = [f.remote_id for f in listing.files if f.file_name == name]
        return ids, listing.complete

    # --- (h)/(i) deletion -------------------------------------------------------------

    def _exhausted(self, row: RowMapping) -> str | None:
        if row["delete_attempts"] >= self._policy.max_delete_attempts:
            return "attempts_exhausted"
        age = datetime.now(UTC) - row["created_at"]
        if age > timedelta(hours=self._policy.max_pending_hours):
            return "pending_hours_exceeded"
        return None

    def _retry_later(
        self,
        row: RowMapping,
        error: str,
        retry_after: int | None,
        fence: sa.ColumnElement[bool] | None,
    ) -> None:
        attempts = row["delete_attempts"] + 1
        _cas(
            self._engine,
            row["id"],
            _S(row["status"]),
            fence,
            delete_attempts=attempts,
            next_attempt_at=sa.func.now() + backoff(attempts, retry_after),
            last_error_class=error,
        )

    async def _attempt(
        self, row: RowMapping, fence: sa.ColumnElement[bool] | None
    ) -> bool:
        """Try one deletion; close on proof, else schedule the next attempt."""
        adapter = self._adapter(row)
        if adapter is None:
            self._retry_later(row, "capability_unsupported", None, fence)
            return False
        try:
            proven = await self._delete(row, adapter)
        except ProviderFailure as failure:
            self._retry_later(
                row, failure.code.value, failure.retry_after_seconds, fence
            )
            return False
        except GatewayError as error:
            self._retry_later(row, error.code.value, None, fence)
            return False
        if proven:
            return _close(self._engine, row["id"], _S(row["status"]), fence)
        self._retry_later(row, "deletion_unproven", None, fence)
        return False

    async def delete_pending(
        self,
        fence: sa.ColumnElement[bool] | None = None,
        *,
        claim: ItemClaim | None = None,
    ) -> list[UUID]:
        """(h) delete ``pending_delete`` files until proven; (i) park the exhausted."""
        closed: list[UUID] = []
        for row in self._rows(_S.PENDING_DELETE):
            item = self._claim(row, fence, claim)
            if item is _TAKEN:
                continue
            reason = self._exhausted(row)
            if reason is not None:
                _park(self._engine, row["id"], _S.PENDING_DELETE, reason, item)
                continue
            if await self._attempt(row, item):
                closed.append(row["id"])
        return closed


def accept_residual(
    engine: Engine, artifact_id: UUID, evidence: str, actor: Actor
) -> bool:
    """
    (j) Close a parked row as an accepted residual risk — never as cleanup.

    Audited in ``ai_admin_audit`` with the remote id, the file name, the
    provider's expiry and the operator's evidence.
    """
    with audited_transaction(engine) as tx:
        row = (
            tx.connection.execute(
                sa.delete(_A)
                .where(
                    _A.c.id == artifact_id,
                    _A.c.status == _S.MANUAL_CLEANUP_REQUIRED.value,
                )
                .returning(
                    _A.c.remote_artifact_id,
                    _A.c.gateway_file_name,
                    _A.c.provider_expires_at,
                    _A.c.status_reason,
                    _A.c.credential_id,
                )
            )
            .mappings()
            .first()
        )
        if row is None:
            return False
        tx.admin(
            actor,
            "remote_artifact.accept_residual",
            "remote_artifact",
            artifact_id,
            {
                "residual_risk": True,
                "remote_artifact_id": row["remote_artifact_id"],
                "gateway_file_name": row["gateway_file_name"],
                "provider_expires_at": _iso(row["provider_expires_at"]),
                "reason": row["status_reason"],
                "credential_id": row["credential_id"],
                "evidence": evidence,
            },
        )
    return True


__all__ = [
    "BATCH",
    "REMOTE_ARTIFACTS",
    "ArtifactCleanup",
    "ArtifactPolicy",
    "ItemClaim",
    "accept_residual",
    "backoff",
]
