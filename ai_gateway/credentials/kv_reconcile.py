"""
The scheduler's side of the ``vault`` KV backend (C-06, D-43, T24): it
**recovers**, not only flags.

Every step runs under the scheduler lease's fence (D-42) and audits what it
changed (actor ``system``/``scheduler``):

* **Prepare recovery** — a version still prepared after
  ``AI_CREDENTIAL_PREPARE_GRACE_SECONDS`` never returned success to its
  caller: its path is removed by a ``metadata`` delete (absent means step 2
  never happened) and its row marked ``aborted_at`` — never deleted, so its
  number stays burned. A ``provisioning`` credential left with no committed
  version becomes ``deleted``.
* **Reconciliation** lists only this installation's namespace
  ``<prefix>/<deployment_id>/`` and classifies each path:

  - version row **aborted**, payload of that same ``prepare_id`` → a stray of
    a known-failed prepare, deleted once older than the grace;
  - version row **destroyed** → material that outlived its destruction (a
    failed delete, or Vault restored): deleted again;
  - version or credential row **absent** (only a restore produces one; it may
    surface long after the first restore scan), or an aborted row whose path
    holds another write's payload → the D-43 **orphan-provider workflow**,
    never a plain deletion: only when the restored database holds the
    provider with the ``endpoint_fingerprint`` the payload records, and the
    listing-scope rule permits a listing under that key, are this
    installation's untracked provider files deleted with the orphan's own
    secret — then the path is destroyed. Otherwise it is reported for manual
    reconciliation (``ai_vault_orphan_paths{state="manual"}``) and never used;
  - a path holding a version at or above its credential's ``next_version`` →
    ``next_version`` is raised above it, so no number a path holds is reused;
  - a **committed, undestroyed version whose path is gone** (committed before
    the scan began, and still absent on a direct read) → ``material_lost_at``
    (alert ``credential_material_lost``), every referencing artifact row moved
    at once to ``manual_cleanup_required (material_lost)`` — D-43 (l) — and a
    lost current version makes an ``active``, ``invalid`` or
    ``reconfirm_required`` credential ``reprovision_required``. It is never
    marked destroyed.

  Keys under the namespace that are not ``<uuid>/v<n>`` are counted and left
  alone.
* **Destruction** — :func:`~ai_gateway.credentials.destruction.destroy_retired`
  marks each unreferenced retired version destroyed (its row kept as a
  tombstone, after every cleanup, D-43); the ``metadata`` delete of its path
  follows the commit, confirmed by a read that finds no path. A delete that
  fails leaves a destroyed row with a path, which reconciliation deletes.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final, Protocol
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import CredentialStatus, RemoteArtifactStatus
from sqlalchemy import Engine, RowMapping

from ai_gateway.controllers.audit import Actor, audited_transaction
from ai_gateway.controllers.bindings import sync_credential_status
from ai_gateway.core.metrics import CREDENTIAL_MATERIAL_LOST, VAULT_ORPHAN_PATHS
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.db_models.registry import ai_provider

# Only this package may import the version table (TID251, ``ruff.toml`` here).
from ai_gateway.db_models.credential_version import ai_credential_version  # noqa: TID251

from .destruction import destroy_retired
from .kek import KekError
from .kv import VaultKvCredentialStore, endpoint_fingerprint
from .store import ResolvedSecret, released

logger = logging.getLogger(__name__)

_C, _V, _A, _P = (
    ai_credential,
    ai_credential_version,
    ai_provider_remote_artifact,
    ai_provider,
)
_S = RemoteArtifactStatus

_SCHEDULER: Final = Actor("system", "scheduler")
_MATERIAL_LOST: Final = "material_lost"

#: ``v<n>``: the only leaf name a version path has.
_VERSION_KEY: Final = re.compile(r"v([1-9][0-9]{0,8})")

#: Statuses a lost current version turns into ``reprovision_required``; a
#: ``disabled`` credential stays the owner's stop (re-enabling it is refused
#: while its pointer names lost material).
_REPROVISION_FROM: Final = frozenset(
    {
        CredentialStatus.ACTIVE.value,
        CredentialStatus.INVALID.value,
        CredentialStatus.RECONFIRM_REQUIRED.value,
    }
)

#: Prepared versions recovered per pass.
RECOVERY_BATCH: Final = 100

Key = tuple[UUID, int]


class OrphanCleaner(Protocol):
    """:class:`~ai_gateway.execution.artifact_scheduler.ArtifactScheduler`'s orphan side."""

    def orphan_listing_permitted(
        self, scope_type: str, incident_listing_consent: bool | None
    ) -> bool:
        """D-43's listing-scope rule for the orphan's own key."""

    async def clean_orphan(
        self, provider: RowMapping, secret: ResolvedSecret
    ) -> bool | None:
        """``True`` cleaned, ``False`` retry, ``None`` the provider keeps no files."""


@dataclass
class ScanResult:
    """One reconciliation pass over the namespace."""

    complete: bool
    started_at: datetime | None = None
    counts: Counter[str] = field(default_factory=Counter)

    @property
    def settled(self) -> bool:
        """A complete listing and no orphan left to retry."""
        return self.complete and not self.counts["orphan_pending"]

    def summary(self) -> dict[str, object]:
        """What the job reports (counts only, never a path or secret)."""
        return {"complete": self.complete, **dict(sorted(self.counts.items()))}


@dataclass(frozen=True)
class _Listing:
    found: dict[Key, str]
    unknown: int
    complete: bool


def _scope(row: RowMapping | dict[str, Any]) -> dict[str, object]:
    return {
        "scope_type": row["scope_type"],
        "tenant_id": row["tenant_id"],
        "owner_user_id": row["owner_user_id"],
    }


class KvReconciler:
    """Prepare recovery, reconciliation and destruction for one installation."""

    def __init__(
        self,
        engine: Engine,
        store: VaultKvCredentialStore,
        *,
        grace_seconds: int,
        cleaner: OrphanCleaner | None,
    ) -> None:
        self._engine = engine
        self._store = store
        self._grace = timedelta(seconds=grace_seconds)
        self._cleaner = cleaner

    # --- fencing ------------------------------------------------------------------

    def _live(self, fence: sa.ColumnElement[bool] | None) -> bool:
        if fence is None:
            return True
        with self._engine.connect() as connection:
            return bool(connection.execute(sa.select(fence)).scalar())

    # --- prepare recovery --------------------------------------------------------------

    def recover(self, fence: sa.ColumnElement[bool] | None = None) -> list[Key]:
        """Roll back every version still prepared after the grace (C-06)."""
        stale = sa.and_(
            _V.c.material_committed_at.is_(None),
            _V.c.aborted_at.is_(None),
            _V.c.kv_path.is_not(None),
            _V.c.created_at < sa.func.now() - self._grace,
        )
        with self._engine.connect() as connection:
            picked = connection.execute(
                sa.select(_V.c.credential_id, _V.c.version)
                .where(stale)
                .order_by(_V.c.created_at)
                .limit(RECOVERY_BATCH)
            ).all()
        rolled: list[Key] = []
        for credential_id, version in picked:
            if self._roll_back(credential_id, version, stale, fence):
                rolled.append((credential_id, version))
        return rolled

    def _roll_back(
        self,
        credential_id: UUID,
        version: int,
        stale: sa.ColumnElement[bool],
        fence: sa.ColumnElement[bool] | None,
    ) -> bool:
        with audited_transaction(self._engine) as tx:
            c = tx.connection
            if fence is not None and not c.execute(sa.select(fence)).scalar():
                return False
            credential = (
                c.execute(
                    sa.select(_C).where(_C.c.id == credential_id).with_for_update()
                )
                .mappings()
                .one()
            )
            row = (
                c.execute(
                    sa.select(_V.c.kv_path)
                    .where(
                        _V.c.credential_id == credential_id,
                        _V.c.version == version,
                        stale,
                    )
                    .with_for_update()
                )
                .mappings()
                .first()
            )
            if row is None:  # committed or aborted meanwhile
                return False
            path_deleted = self._store.purge(row["kv_path"])
            c.execute(
                sa.update(_V)
                .where(_V.c.credential_id == credential_id, _V.c.version == version)
                .values(aborted_at=sa.func.now())
            )
            metadata: dict[str, object] = {
                "version": version,
                "path_deleted": path_deleted,
            }
            if credential["status"] == CredentialStatus.PROVISIONING.value:
                committed = c.execute(
                    sa.select(_V.c.version).where(
                        _V.c.credential_id == credential_id,
                        _V.c.material_committed_at.is_not(None),
                    )
                ).first()
                if committed is None:
                    c.execute(
                        sa.update(_C)
                        .where(_C.c.id == credential_id)
                        .values(
                            status=CredentialStatus.DELETED.value,
                            deleted_at=sa.func.now(),
                            updated_at=sa.func.now(),
                        )
                    )
                    metadata["status"] = {
                        "before": credential["status"],
                        "after": CredentialStatus.DELETED.value,
                    }
            tx.credential(
                _SCHEDULER,
                "credential.prepare_rolled_back",
                credential_id,
                _scope(credential),
                metadata,
            )
        return True

    # --- the namespace listing ---------------------------------------------------------

    def _listing(self) -> _Listing:
        """Every ``<uuid>/v<n>`` path of this installation's namespace."""
        namespace = self._store.namespace
        found: dict[Key, str] = {}
        unknown = 0
        try:
            for folder in self._store.kv.list(namespace):
                name = folder.removesuffix("/")
                try:
                    credential_id = UUID(name)
                except ValueError:
                    credential_id = None
                if (
                    not folder.endswith("/")
                    or credential_id is None
                    or str(credential_id) != name
                ):
                    unknown += 1
                    continue
                for leaf in self._store.kv.list(f"{namespace}/{name}"):
                    match = _VERSION_KEY.fullmatch(leaf)
                    if match is None:
                        unknown += 1
                        continue
                    version = int(match[1])
                    found[(credential_id, version)] = self._store.path(
                        credential_id, version
                    )
        except KekError:
            return _Listing(found, unknown, complete=False)
        return _Listing(found, unknown, complete=True)

    # --- reconciliation ---------------------------------------------------------------

    async def reconcile(
        self, fence: sa.ColumnElement[bool] | None = None
    ) -> ScanResult:
        """One full pass over the namespace (module docstring)."""
        with self._engine.connect() as connection:
            started = connection.execute(sa.select(sa.func.now())).scalar_one()
        listing = self._listing()
        result = ScanResult(listing.complete, started)
        result.counts["unknown_keys"] = listing.unknown
        if not listing.complete or not self._live(fence):
            result.complete = False
            return result
        ids = {credential_id for credential_id, _version in listing.found}
        versions, credentials = self._rows(ids)
        result.counts["next_version_raised"] = self._raise(
            listing.found, credentials, fence
        )
        orphans: list[Key] = []
        for key, path in sorted(listing.found.items()):
            row = versions.get(key)
            if row is None:
                orphans.append(key)
            elif row["material_destroyed_at"] is not None:
                if self._live(fence) and self._store.purge(path):
                    result.counts["destroyed_path_deleted"] += 1
            elif row["aborted_at"] is not None:
                self._aborted(key, path, row, started, fence, result, orphans)
        result.counts["material_lost"] = self._material_loss(
            listing.found, started, fence
        )
        for key in orphans:
            outcome = await self._orphan(key, credentials.get(key[0]), fence)
            result.counts[f"orphan_{outcome}"] += 1
        VAULT_ORPHAN_PATHS.labels(state="manual").set(result.counts["orphan_manual"])
        VAULT_ORPHAN_PATHS.labels(state="pending").set(result.counts["orphan_pending"])
        return result

    def _rows(
        self, ids: set[UUID]
    ) -> tuple[dict[Key, RowMapping], dict[UUID, RowMapping]]:
        if not ids:
            return {}, {}
        with self._engine.connect() as connection:
            versions = {
                (row["credential_id"], row["version"]): row
                for row in connection.execute(
                    sa.select(_V).where(_V.c.credential_id.in_(ids))
                ).mappings()
            }
            credentials = {
                row["id"]: row
                for row in connection.execute(
                    sa.select(_C).where(_C.c.id.in_(ids))
                ).mappings()
            }
        return versions, credentials

    def _raise(
        self,
        found: dict[Key, str],
        credentials: dict[UUID, RowMapping],
        fence: sa.ColumnElement[bool] | None,
    ) -> int:
        """Raise ``next_version`` above every version a surviving path holds."""
        highest: dict[UUID, int] = {}
        for credential_id, version in found:
            if credential_id in credentials:
                highest[credential_id] = max(version, highest.get(credential_id, 0))
        raised = 0
        for credential_id, version in sorted(highest.items()):
            if credentials[credential_id]["next_version"] > version:
                continue
            with audited_transaction(self._engine) as tx:
                where = sa.and_(_C.c.id == credential_id, _C.c.next_version <= version)
                if fence is not None:
                    where = sa.and_(where, fence)
                row = (
                    tx.connection.execute(
                        sa.update(_C)
                        .where(where)
                        .values(next_version=version + 1, updated_at=sa.func.now())
                        .returning(_C.c.scope_type, _C.c.tenant_id, _C.c.owner_user_id)
                    )
                    .mappings()
                    .first()
                )
                if row is None:
                    continue
                tx.credential(
                    _SCHEDULER,
                    "credential.next_version_raised",
                    credential_id,
                    _scope(row),
                    {"next_version": version + 1},
                )
            raised += 1
        return raised

    def _aborted(
        self,
        key: Key,
        path: str,
        row: RowMapping,
        started: datetime,
        fence: sa.ColumnElement[bool] | None,
        result: ScanResult,
        orphans: list[Key],
    ) -> None:
        """A path under an aborted version: its own stray, or foreign material."""
        try:
            payload = self._store.kv.read(path)
        except KekError:
            result.complete = False
            return
        if payload is None:
            return
        if payload.get("prepare_id") != row["prepare_id"]:
            orphans.append(key)  # another write's material: never a plain delete
            return
        if row["created_at"] + self._grace > started:
            return
        if self._live(fence) and self._store.purge(path):
            result.counts["stray_deleted"] += 1

    # --- material loss ---------------------------------------------------------------

    def _material_loss(
        self,
        found: dict[Key, str],
        started: datetime,
        fence: sa.ColumnElement[bool] | None,
    ) -> int:
        live = sa.and_(
            _V.c.kv_path.is_not(None),
            _V.c.material_committed_at.is_not(None),
            _V.c.material_destroyed_at.is_(None),
            _V.c.material_lost_at.is_(None),
            _V.c.aborted_at.is_(None),
        )
        with self._engine.connect() as connection:
            committed = connection.execute(
                sa.select(_V.c.credential_id, _V.c.version, _V.c.kv_path).where(
                    live,
                    _V.c.material_committed_at < started,
                    _V.c.kv_path.startswith(self._store.namespace + "/"),
                )
            ).all()
        lost = 0
        for credential_id, version, path in committed:
            if (credential_id, version) in found:
                continue
            try:
                if self._store.kv.exists(path):  # a listing race, not a loss
                    continue
            except KekError:
                continue
            if self._mark_lost(credential_id, version, live, fence):
                lost += 1
        return lost

    def _mark_lost(
        self,
        credential_id: UUID,
        version: int,
        live: sa.ColumnElement[bool],
        fence: sa.ColumnElement[bool] | None,
    ) -> bool:
        with audited_transaction(self._engine) as tx:
            c = tx.connection
            if fence is not None and not c.execute(sa.select(fence)).scalar():
                return False
            credential = (
                c.execute(
                    sa.select(_C).where(_C.c.id == credential_id).with_for_update()
                )
                .mappings()
                .one()
            )
            marked = c.execute(
                sa.update(_V)
                .where(
                    _V.c.credential_id == credential_id, _V.c.version == version, live
                )
                .values(material_lost_at=sa.func.now())
                .returning(_V.c.version)
            ).first()
            if marked is None:
                return False
            parked = c.execute(
                sa.update(_A)
                .where(
                    _A.c.credential_id == credential_id,
                    _A.c.credential_version == version,
                    sa.or_(
                        _A.c.status != _S.MANUAL_CLEANUP_REQUIRED.value,
                        _A.c.status_reason.is_distinct_from(_MATERIAL_LOST),
                    ),
                )
                .values(
                    status=_S.MANUAL_CLEANUP_REQUIRED.value,
                    status_reason=_MATERIAL_LOST,
                    next_attempt_at=sa.func.now(),
                )
                .returning(_A.c.id)
            ).all()
            metadata: dict[str, object] = {
                "version": version,
                "artifacts_parked": len(parked),
            }
            if (
                credential["current_version"] == version
                and credential["status"] in _REPROVISION_FROM
            ):
                c.execute(
                    sa.update(_C)
                    .where(_C.c.id == credential_id)
                    .values(
                        status=CredentialStatus.REPROVISION_REQUIRED.value,
                        updated_at=sa.func.now(),
                    )
                )
                metadata["status"] = {
                    "before": credential["status"],
                    "after": CredentialStatus.REPROVISION_REQUIRED.value,
                }
                metadata["bindings_changed"] = sync_credential_status(c, credential_id)
            tx.credential(
                _SCHEDULER,
                "credential.material_lost",
                credential_id,
                _scope(credential),
                metadata,
            )
        CREDENTIAL_MATERIAL_LOST.inc()
        logger.warning(
            "credential_material_lost credential_id=%s version=%s artifacts_parked=%s",
            credential_id,
            version,
            len(parked),
        )
        for (artifact_id,) in parked:
            logger.warning(
                "remote_artifact.manual_cleanup_required artifact_id=%s reason=%s",
                artifact_id,
                _MATERIAL_LOST,
            )
        return True

    # --- the orphan-provider workflow (D-43) -------------------------------------------

    def _manual(self, key: Key, reason: str) -> str:
        logger.warning(
            "credential.vault_orphan_manual credential_id=%s version=%s reason=%s",
            key[0],
            key[1],
            reason,
        )
        return "manual"

    async def _orphan(
        self,
        key: Key,
        credential: RowMapping | None,
        fence: sa.ColumnElement[bool] | None,
    ) -> str:
        """``cleaned``, ``pending`` (retry next pass) or ``manual``."""
        path = self._store.path(*key)
        try:
            payload = self._store.kv.read(path)
        except KekError:
            return "pending"
        if payload is None:
            return "gone"
        if (
            payload.get("deployment_id") != self._store.deployment_id
            or payload.get("credential_id") != str(key[0])
            or payload.get("version") != key[1]
            or not isinstance(payload.get("secret"), str)
        ):
            return self._manual(key, "identity_mismatch")
        provider = self._provider(payload)
        if provider is None:
            return self._manual(key, "provider_unknown")
        if self._cleaner is None:
            return "pending"
        consent = None if credential is None else credential["incident_listing_consent"]
        if not self._cleaner.orphan_listing_permitted(
            str(payload.get("scope_type")), consent
        ):
            return self._manual(key, "listing_not_permitted")
        secret = ResolvedSecret(str(payload["secret"]).encode("utf-8"))
        with released(secret):
            outcome = await self._cleaner.clean_orphan(provider, secret)
        if outcome is False or not self._live(fence):
            return "pending"
        if not self._store.purge(path):
            return "pending"
        with audited_transaction(self._engine) as tx:
            tx.admin(
                _SCHEDULER,
                "credential.vault_orphan_reconciled",
                "credential",
                key[0],
                {
                    "version": key[1],
                    "provider_id": str(provider["id"]),
                    "provider_files_cleaned": outcome is True,
                },
            )
        return "cleaned"

    def _provider(self, payload: dict[str, Any]) -> RowMapping | None:
        """The restored database's provider, only if its endpoint is the same."""
        try:
            provider_id = UUID(str(payload.get("provider_id")))
        except ValueError:
            return None
        with self._engine.connect() as connection:
            provider = (
                connection.execute(sa.select(_P).where(_P.c.id == provider_id))
                .mappings()
                .first()
            )
        if provider is None:
            return None
        if endpoint_fingerprint(provider) != payload.get("endpoint_fingerprint"):
            return None
        return provider

    # --- destruction ------------------------------------------------------------------

    def destroy(self, fence: sa.ColumnElement[bool] | None = None) -> dict[str, int]:
        """Destroy unreferenced retired versions, then delete each one's path."""
        destroyed = destroy_retired(self._engine, fence=fence)
        deleted = sum(
            1
            for credential_id, version in destroyed
            if self._store.purge(self._store.path(UUID(credential_id), version))
        )
        return {"destroyed": len(destroyed), "paths_deleted": deleted}

    # --- one scheduler pass -----------------------------------------------------------

    async def run(
        self, fence: sa.ColumnElement[bool] | None = None
    ) -> dict[str, object]:
        """Recovery, reconciliation, destruction: the ``credentials`` job."""
        recovered = self.recover(fence)
        scan = await self.reconcile(fence)
        return {
            "recovered": len(recovered),
            "scan": scan.summary(),
            **self.destroy(fence),
        }


__all__ = [
    "RECOVERY_BATCH",
    "KvReconciler",
    "OrphanCleaner",
    "ScanResult",
]
