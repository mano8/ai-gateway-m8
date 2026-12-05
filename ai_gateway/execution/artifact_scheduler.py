"""
Remote provider artifacts (D-43): the scheduler's listing and sweep jobs.

:class:`ArtifactScheduler` is every scheduler-owned transition: the cleanup
of :class:`~ai_gateway.execution.artifact_jobs.ArtifactCleanup` plus (d)/(e)/(f)
incident listings for ``uploading_unknown_id`` rows, (j)/(k) parked rows and
late discovery, the periodic sweep of platform credentials, and the
``ai_remote_artifacts`` gauge. Each job returns the ids it moved.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import (
    CredentialStatus,
    RemoteArtifactStatus,
    ScopeType,
)
from sqlalchemy import RowMapping

from ai_gateway.core.errors import GatewayError
from ai_gateway.credentials.store import ResolvedSecret
from ai_gateway.db_models.accounting import ai_execution
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.registry import ai_provider
from ai_gateway.providers.base import OcrAdapter
from ai_gateway.providers.errors import ProviderFailure
from ai_gateway.providers.http import Deadline, ProviderEndpoint

from .artifact_jobs import (
    _TAKEN,
    PARKED_RETRY,
    RELIST,
    REMOTE_ARTIFACTS,
    ArtifactCleanup,
    ItemClaim,
)
from .artifacts import _cas, _close, _epoch, _park, file_prefix

logger = logging.getLogger(__name__)

_A = ai_provider_remote_artifact
_E = ai_execution
_S = RemoteArtifactStatus


class ArtifactScheduler(ArtifactCleanup):
    """Every scheduler-owned D-43 transition; each returns the ids it moved."""

    # --- (d)/(e)/(f) incident listings ---------------------------------------------

    def _listing_permitted(self, row: RowMapping) -> bool:
        if row["scope_type"] == ScopeType.GLOBAL.value:
            return self._policy.platform_incident_listing
        return bool(row["incident_listing_consent"])

    def _past_grace(self, moment: datetime | None) -> bool:
        return moment is not None and moment + self._grace < datetime.now(UTC)

    async def resolve_unknown(
        self,
        fence: sa.ColumnElement[bool] | None = None,
        *,
        claim: ItemClaim | None = None,
    ) -> list[UUID]:
        """Find, or give up on, the files whose id never came back."""
        moved: list[UUID] = []
        for row in self._rows(_S.UPLOADING_UNKNOWN_ID):
            item = self._claim(row, fence, claim)
            if item is _TAKEN:
                continue
            if await self._resolve_one(row, item):
                moved.append(row["id"])
            else:
                self._later(row, _S.UPLOADING_UNKNOWN_ID, RELIST, item)
        return moved

    def _later(
        self,
        row: RowMapping,
        status: _S,
        wait: timedelta,
        fence: sa.ColumnElement[bool] | None,
    ) -> None:
        """Push an unresolved row back, so no batch is starved by it."""
        _cas(
            self._engine, row["id"], status, fence, next_attempt_at=sa.func.now() + wait
        )

    async def _resolve_one(
        self, row: RowMapping, fence: sa.ColumnElement[bool] | None
    ) -> bool:
        adapter = self._adapter(row)
        if adapter is None or not self._listing_permitted(row):
            if self._past_grace(row["upload_deadline_at"]):
                return _park(
                    self._engine,
                    row["id"],
                    _S.UPLOADING_UNKNOWN_ID,
                    "listing_not_permitted",
                    fence,
                )
            return False
        try:
            ids, complete = await self._list(row, adapter, row["gateway_file_name"])
        except (ProviderFailure, GatewayError):
            return False
        if ids:
            return _cas(
                self._engine,
                row["id"],
                _S.UPLOADING_UNKNOWN_ID,
                fence,
                status=_S.PENDING_DELETE.value,
                remote_artifact_id=ids[0],
                next_attempt_at=sa.func.now(),
            )
        if not complete:
            return False
        return self._negative(row, adapter, fence)

    def _negative(
        self, row: RowMapping, adapter: OcrAdapter, fence: sa.ColumnElement[bool] | None
    ) -> bool:
        """One complete negative listing: evidence only, unless documented as proof."""
        if not self._past_grace(row["upload_deadline_at"]):
            return False  # too early for a listing to count at all
        proofs = adapter.proofs
        if proofs.absence_proof and proofs.list_consistency == "documented_strong":
            return _close(
                self._engine, row["id"], _S.UPLOADING_UNKNOWN_ID, fence
            )  # (e)
        first = row["first_negative_listing_at"] or datetime.now(UTC)
        count = row["negative_listings"] + 1
        if count >= self._policy.negative_listings and self._past_grace(first):
            return _park(
                self._engine,
                row["id"],
                _S.UPLOADING_UNKNOWN_ID,
                "absence_unproven",
                fence,
            )
        _cas(
            self._engine,
            row["id"],
            _S.UPLOADING_UNKNOWN_ID,
            fence,
            negative_listings=count,
            first_negative_listing_at=sa.func.coalesce(
                _A.c.first_negative_listing_at, sa.func.now()
            ),
        )
        return False

    # --- (j)/(k) parked rows ----------------------------------------------------------

    async def revisit_parked(
        self,
        fence: sa.ColumnElement[bool] | None = None,
        *,
        claim: ItemClaim | None = None,
    ) -> list[UUID]:
        """
        (j) a later proof closes a parked row; (k) a late listing un-parks one.

        A row parked because its version's material was lost has no secret to
        prove anything with: only ``accept-residual`` closes it (D-43).
        """
        moved: list[UUID] = []
        lost = _A.c.status_reason.is_distinct_from("material_lost")
        for row in self._rows(_S.MANUAL_CLEANUP_REQUIRED, where=lost):
            item = self._claim(row, fence, claim)
            if item is _TAKEN:
                continue
            if await self._revisit(row, item):
                moved.append(row["id"])
            else:
                self._later(row, _S.MANUAL_CLEANUP_REQUIRED, self._wait(row), item)
        return moved

    @staticmethod
    def _wait(row: RowMapping) -> timedelta:
        """Until the provider's own expiry, once; daily after it."""
        expires = row["provider_expires_at"]
        now = datetime.now(UTC)
        if expires is not None and expires > now:
            return expires - now
        return PARKED_RETRY

    async def _revisit(
        self, row: RowMapping, fence: sa.ColumnElement[bool] | None
    ) -> bool:
        adapter = self._adapter(row)
        if adapter is None:
            return False
        if row["status_reason"] == "absence_unproven":
            return await self._rediscover(row, adapter, fence)
        if row["remote_artifact_id"] is None:
            return False  # nothing to name: only accept-residual closes it
        expires = row["provider_expires_at"]
        if expires is not None and expires > datetime.now(UTC):
            return False  # re-attempted once after the provider's own expiry
        try:
            proven = await self._delete(row, adapter)
        except (ProviderFailure, GatewayError):
            return False
        return proven and _close(
            self._engine, row["id"], _S.MANUAL_CLEANUP_REQUIRED, fence
        )

    async def _rediscover(
        self, row: RowMapping, adapter: OcrAdapter, fence: sa.ColumnElement[bool] | None
    ) -> bool:
        if not self._listing_permitted(row):
            return False
        try:
            ids, _complete = await self._list(row, adapter, row["gateway_file_name"])
        except (ProviderFailure, GatewayError):
            return False
        if not ids:
            return False
        return _cas(
            self._engine,
            row["id"],
            _S.MANUAL_CLEANUP_REQUIRED,
            fence,
            status=_S.PENDING_DELETE.value,
            status_reason=None,
            remote_artifact_id=ids[0],
            delete_attempts=0,
            next_attempt_at=sa.func.now(),
        )

    # --- the periodic sweep ---------------------------------------------------------

    def _platform_keys(self) -> list[RowMapping]:
        c, p = ai_credential, ai_provider
        statement = (
            sa.select(
                c.c.id.label("credential_id"),
                c.c.current_version.label("credential_version"),
                c.c.provider_id,
                p.c.provider_type,
                p.c.base_url,
                p.c.boundary,
                p.c.auth_type,
                p.c.auth_header_name,
            )
            .join(p, p.c.id == c.c.provider_id)
            .where(
                c.c.scope_type == ScopeType.GLOBAL.value,
                c.c.status == CredentialStatus.ACTIVE.value,
                c.c.current_version.is_not(None),
            )
        )
        with self._engine.connect() as connection:
            return list(connection.execute(statement).mappings())

    def _tracked(self, names: list[str]) -> set[str]:
        if not names:
            return set()
        with self._engine.connect() as connection:
            rows = connection.execute(
                sa.select(_A.c.gateway_file_name).where(
                    _A.c.gateway_file_name.in_(names)
                )
            )
            return {row[0] for row in rows}

    async def sweep(self) -> list[str]:
        """
        Delete untracked files of this installation's prefix, platform keys only.

        Only when ``AI_REMOTE_ARTIFACT_PLATFORM_SWEEP_ENABLED``; never over a
        tenant's or a user's account (no safe server-side filter is
        documented). A file younger than the total deadline plus the grace
        may still be an upload in flight and is left alone.
        """
        if not self._policy.platform_sweep_enabled:
            return []
        deleted: list[str] = []
        cutoff = datetime.now(UTC) - timedelta(
            seconds=self._policy.total_deadline_seconds
            + self._policy.visibility_grace_seconds
        )
        for key in self._platform_keys():
            adapter = self._adapter(key)
            if adapter is None:
                continue
            deleted += await self._sweep_key(key, adapter, cutoff)
        return deleted

    async def _sweep_key(
        self, key: RowMapping, adapter: OcrAdapter, cutoff: datetime
    ) -> list[str]:
        prefix = file_prefix(self._policy.deployment_id)
        deleted: list[str] = []
        try:
            with ExitStack() as stack:
                secret = await asyncio.to_thread(
                    self._secret, stack, key["credential_id"], key["credential_version"]
                )
                async with self._clients.client(self._endpoint(key)) as client:
                    deadline = Deadline.after(self._policy.timeout_seconds)
                    listing = await adapter.list_files(client, secret, deadline, prefix)
                    tracked = self._tracked([f.file_name for f in listing.files])
                    for remote in listing.files:
                        created = _epoch(remote.created_at)
                        if (
                            remote.file_name in tracked
                            or created is None
                            or created > cutoff
                        ):
                            continue
                        if await adapter.delete_file(
                            client, secret, deadline, remote.remote_id
                        ):
                            deleted.append(remote.remote_id)
        except (ProviderFailure, GatewayError):
            return deleted
        return deleted

    # --- an orphan Vault path's files (D-43, T24) --------------------------------------

    def orphan_listing_permitted(
        self, scope_type: str, incident_listing_consent: bool | None
    ) -> bool:
        """D-43's listing-scope rule for an orphan path's own key."""
        if scope_type == ScopeType.GLOBAL.value:
            return self._policy.platform_incident_listing
        return bool(incident_listing_consent)

    async def clean_orphan(
        self, provider: RowMapping, secret: ResolvedSecret
    ) -> bool | None:
        """
        Delete every untracked file of this installation's prefix under an
        orphan path's own key, on the provider the restored database holds.

        ``None`` when the provider type keeps no files (nothing to clean),
        ``True`` once a complete listing found nothing left that a deletion
        proof did not close, ``False`` otherwise (the next pass retries).
        A file an artifact row tracks belongs to that row's cleanup.
        """
        adapter = self._adapter(provider)
        if adapter is None:
            return None
        prefix = file_prefix(self._policy.deployment_id)
        try:
            async with self._clients.client(
                ProviderEndpoint.from_row(dict(provider))
            ) as client:
                deadline = Deadline.after(self._policy.timeout_seconds)
                listing = await adapter.list_files(client, secret, deadline, prefix)
                mine = [f for f in listing.files if f.file_name.startswith(prefix)]
                tracked = self._tracked([f.file_name for f in mine])
                proven = True
                for remote in mine:
                    if remote.file_name in tracked:
                        continue
                    if not await adapter.delete_file(
                        client, secret, deadline, remote.remote_id
                    ):
                        proven = False
        except (ProviderFailure, GatewayError):
            return False
        return proven and listing.complete

    # --- the residual acceptance and the gauge --------------------------------------

    def refresh_gauge(self) -> dict[str, int]:
        """Set ``ai_remote_artifacts{status}`` from the stored rows."""
        with self._engine.connect() as connection:
            rows = connection.execute(
                sa.select(_A.c.status, sa.func.count()).group_by(_A.c.status)
            ).all()
        counts: dict[str, int] = {str(status): int(count) for status, count in rows}
        for status in _S:
            REMOTE_ARTIFACTS.labels(status=status.value).set(
                counts.get(status.value, 0)
            )
        return counts


__all__ = ["ArtifactScheduler"]
