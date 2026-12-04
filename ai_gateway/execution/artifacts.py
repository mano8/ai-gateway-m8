"""
Remote provider artifacts (D-43): the handler's transitions.

A provider-side temporary file is durable state from **before** its first
upload byte. Every transition is a compare-and-set on the stored status (the
T16 trigger refuses any other), "closed" means the row is deleted — which
alone releases the credential-version foreign key — and every scheduler
transition can carry the scheduler's fence (``T33a``); the jobs that reach a
provider per row also take a per-item claim (:class:`ItemClaim`, D-42).

**Handler** (:class:`ExecutionArtifacts`): (a) ``∅ → uploading`` committed
together with ``first_byte_sent_at`` immediately before the upload's first
byte, ``upload_deadline_at`` = the execution's stored deadline; (b)
``uploading → active`` when the id comes back, before it is used — or (d)
``uploading_unknown_id → pending_delete`` when a scheduler moved the row
first; (c) ``uploading → uploading_unknown_id`` on a lost answer; (g) ``active
→ pending_delete`` in the adapter's ``finally``; (h) closed on the
provider's deletion proof for the recorded id.

**Scheduler** (:class:`~ai_gateway.execution.artifact_scheduler.ArtifactScheduler`,
in :mod:`~ai_gateway.execution.artifact_jobs` and
:mod:`~ai_gateway.execution.artifact_scheduler`): (c) aged ``uploading`` rows; (g)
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
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import (
    RemoteArtifactStatus,
)
from sqlalchemy import Engine

from ai_gateway.credentials.obligations import note_upload_deadline
from ai_gateway.db_models._common import ExecutionStatus
from ai_gateway.db_models.accounting import ai_execution
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.providers.http import (
    DispatchProgress,
)

logger = logging.getLogger(__name__)

_A = ai_provider_remote_artifact
_E = ai_execution
_S = RemoteArtifactStatus


def file_name(deployment_id: str, execution_id: UUID) -> str:
    """The only name a provider ever sees: ``m8ai-<deployment>-<execution>``."""
    return f"m8ai-{deployment_id}-{execution_id}"


def file_prefix(deployment_id: str) -> str:
    """The prefix every file of this installation carries."""
    return f"m8ai-{deployment_id}-"


def _epoch(value: int | None) -> datetime | None:
    return None if value is None else datetime.fromtimestamp(value, UTC)


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def _cas(
    engine: Engine,
    artifact_id: UUID,
    expected: _S,
    fence: sa.ColumnElement[bool] | None = None,
    **values: object,
) -> bool:
    where = sa.and_(_A.c.id == artifact_id, _A.c.status == expected.value)
    if fence is not None:
        where = sa.and_(where, fence)
    with engine.begin() as connection:
        row = connection.execute(
            sa.update(_A).where(where).values(**values).returning(_A.c.id)
        ).first()
    return row is not None


def _close(
    engine: Engine,
    artifact_id: UUID,
    expected: _S,
    fence: sa.ColumnElement[bool] | None = None,
) -> bool:
    where = sa.and_(_A.c.id == artifact_id, _A.c.status == expected.value)
    if fence is not None:
        where = sa.and_(where, fence)
    with engine.begin() as connection:
        row = connection.execute(sa.delete(_A).where(where).returning(_A.c.id)).first()
    return row is not None


def _park(
    engine: Engine,
    artifact_id: UUID,
    expected: _S,
    reason: str,
    fence: sa.ColumnElement[bool] | None = None,
) -> bool:
    """Move a row to ``manual_cleanup_required``; every entry is alerted."""
    parked = _cas(
        engine,
        artifact_id,
        expected,
        fence,
        status=_S.MANUAL_CLEANUP_REQUIRED.value,
        status_reason=reason,
        next_attempt_at=sa.func.now(),
    )
    if parked:
        logger.warning(
            "remote_artifact.manual_cleanup_required artifact_id=%s reason=%s",
            artifact_id,
            reason,
        )
    return parked


# --- the handler's transitions -------------------------------------------------------


def record_intent(
    engine: Engine,
    *,
    artifact_id: UUID,
    execution_id: UUID,
    provider_id: UUID,
    credential_id: UUID,
    credential_version: int,
    gateway_file_name: str,
) -> bool:
    """
    (a) The upload intent and ``first_byte_sent_at``, in one transaction.

    Only while the execution is ``dispatching`` inside its stored deadline;
    ``False`` otherwise, and no byte may follow.
    """
    with engine.begin() as connection:
        execution = connection.execute(
            sa.update(_E)
            .where(
                _E.c.id == execution_id,
                _E.c.status == ExecutionStatus.DISPATCHING.value,
                _E.c.dispatch_deadline_at > sa.func.now(),
            )
            .values(
                first_byte_sent_at=sa.func.coalesce(
                    _E.c.first_byte_sent_at, sa.func.now()
                ),
                updated_at=sa.func.now(),
            )
            .returning(_E.c.dispatch_deadline_at)
        ).first()
        if execution is None:
            return False
        deadline = execution[0]
        connection.execute(
            sa.insert(_A).values(
                id=artifact_id,
                execution_id=execution_id,
                provider_id=provider_id,
                credential_id=credential_id,
                credential_version=credential_version,
                gateway_file_name=gateway_file_name,
                status=_S.UPLOADING.value,
                upload_deadline_at=deadline,
            )
        )
        note_upload_deadline(connection, credential_id, credential_version, deadline)
    return True


class Recorder(Protocol):
    """The execution's progress: commits a transaction that records the byte."""

    async def record_with(
        self, record: Callable[[], bool], *, once: bool = False
    ) -> None:
        """Commit ``record``; ``timeout`` when it matched no sendable row."""


class _IntentProgress:
    """A request's progress whose first byte commits the upload intent."""

    def __init__(self, artifacts: ExecutionArtifacts) -> None:
        self._artifacts = artifacts

    async def first_byte_sent(self) -> None:
        await self._artifacts.intent()


class ExecutionArtifacts:
    """The D-43 handler transitions of one execution's upload."""

    def __init__(
        self,
        engine: Engine,
        progress: Recorder,
        *,
        execution_id: UUID,
        provider_id: UUID,
        credential_id: UUID,
        credential_version: int,
        deployment_id: str,
    ) -> None:
        self._engine = engine
        self._progress = progress
        self._execution_id = execution_id
        self._provider_id = provider_id
        self._credential_id = credential_id
        self._version = credential_version
        self._artifact_id: UUID | None = None
        self._lock = asyncio.Lock()
        self.gateway_file_name = file_name(deployment_id, execution_id)

    @property
    def intended(self) -> bool:
        """Whether the intent row exists (bytes may have left)."""
        return self._artifact_id is not None

    @property
    def artifact_id(self) -> UUID | None:
        """The intent row's id, once committed."""
        return self._artifact_id

    def intent_progress(self) -> DispatchProgress:
        """Progress whose first byte also commits the upload intent (a)."""
        return _IntentProgress(self)

    async def intent(self) -> None:
        """(a), once; a row that can no longer send gets no byte (``timeout``)."""
        async with self._lock:
            if self._artifact_id is not None:
                return
            artifact_id = uuid.uuid4()
            await self._progress.record_with(
                partial(
                    record_intent,
                    self._engine,
                    artifact_id=artifact_id,
                    execution_id=self._execution_id,
                    provider_id=self._provider_id,
                    credential_id=self._credential_id,
                    credential_version=self._version,
                    gateway_file_name=self.gateway_file_name,
                )
            )
            self._artifact_id = artifact_id

    def _id(self) -> UUID:
        assert self._artifact_id is not None  # nosec B101 - after intent()
        return self._artifact_id

    async def activate(self, remote_id: str, expires_at: int | None) -> bool:
        """(b) ``uploading → active``; or (d) when a scheduler moved it first."""
        values = {
            "remote_artifact_id": remote_id,
            "provider_expires_at": _epoch(expires_at),
        }
        if await asyncio.to_thread(
            _cas,
            self._engine,
            self._id(),
            _S.UPLOADING,
            None,
            status=_S.ACTIVE.value,
            **values,
        ):
            return True
        await asyncio.to_thread(
            _cas,
            self._engine,
            self._id(),
            _S.UPLOADING_UNKNOWN_ID,
            None,
            status=_S.PENDING_DELETE.value,
            next_attempt_at=sa.func.now(),
            **values,
        )
        return False

    async def lost(self) -> None:
        """(c) the id never came back: the scheduler's listings own the row."""
        await asyncio.to_thread(
            _cas,
            self._engine,
            self._id(),
            _S.UPLOADING,
            None,
            status=_S.UPLOADING_UNKNOWN_ID.value,
        )

    async def release(self) -> None:
        """(g) ``active → pending_delete``, in the adapter's ``finally``."""
        await asyncio.to_thread(
            _cas,
            self._engine,
            self._id(),
            _S.ACTIVE,
            None,
            status=_S.PENDING_DELETE.value,
            next_attempt_at=sa.func.now(),
        )

    async def deleted(self) -> None:
        """(h) closed on the deletion proof."""
        await asyncio.to_thread(_close, self._engine, self._id(), _S.PENDING_DELETE)


__all__ = [
    "ExecutionArtifacts",
    "file_name",
    "file_prefix",
    "record_intent",
]
