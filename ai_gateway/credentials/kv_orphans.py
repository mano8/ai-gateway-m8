"""
The D-43 orphan-provider workflow of the ``vault`` KV backend (T24).

An orphan is a path under this installation's namespace that no version row
accounts for: its version or credential row is absent (only a restore
produces one), or an aborted row's path holds another write's payload. It is
never plainly deleted. Only when the restored database holds the provider
with the ``endpoint_fingerprint`` the payload records, and the listing-scope
rule permits a listing under that key, are this installation's untracked
provider files deleted with the orphan's own secret; then the path is
destroyed. Otherwise the orphan is reported for manual reconciliation
(``ai_vault_orphan_paths{state="manual"}``) and never used.
:class:`~ai_gateway.credentials.kv_reconcile.KvReconciler` runs it for each
orphan its scan finds.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Final, Protocol
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy import Engine, RowMapping

from ai_gateway.controllers.audit import Actor, audited_transaction
from ai_gateway.db_models.registry import ai_provider

from .kek import KekError
from .kv import VaultKvCredentialStore, endpoint_fingerprint
from .store import ResolvedSecret, released

logger = logging.getLogger(__name__)

_SCHEDULER: Final = Actor("system", "scheduler")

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


def _manual(key: Key, reason: str) -> str:
    # Logs the credential's id, a version number and a reason, never the
    # secret; the rule matches the word "credential" in the event name.
    logger.warning(  # nosemgrep
        "credential.vault_orphan_manual credential_id=%s version=%s reason=%s",
        key[0],
        key[1],
        reason,
    )
    return "manual"


class OrphanWorkflow:
    """Settles one orphan path at a time (module docstring)."""

    def __init__(
        self,
        engine: Engine,
        store: VaultKvCredentialStore,
        cleaner: OrphanCleaner | None,
    ) -> None:
        self._engine = engine
        self._store = store
        self._cleaner = cleaner

    async def settle(
        self, key: Key, credential: RowMapping | None, live: Callable[[], bool]
    ) -> str:
        """``cleaned``, ``gone``, ``pending`` (retry next pass) or ``manual``."""
        path = self._store.path(*key)
        try:
            payload = self._store.kv.read(path)
        except KekError:
            return "pending"
        if payload is None:
            return "gone"
        if not self._identity_holds(key, payload):
            return _manual(key, "identity_mismatch")
        provider = self._provider(payload)
        if provider is None:
            return _manual(key, "provider_unknown")
        return await self._clean(key, payload, provider, credential, live)

    async def _clean(
        self,
        key: Key,
        payload: dict[str, Any],
        provider: RowMapping,
        credential: RowMapping | None,
        live: Callable[[], bool],
    ) -> str:
        """The provider's untracked files, then the path, under the listing rule."""
        cleaner = self._cleaner
        if cleaner is None:
            return "pending"
        consent = None if credential is None else credential["incident_listing_consent"]
        if not cleaner.orphan_listing_permitted(
            str(payload.get("scope_type")), consent
        ):
            return _manual(key, "listing_not_permitted")
        secret = ResolvedSecret(str(payload["secret"]).encode("utf-8"))
        with released(secret):
            outcome = await cleaner.clean_orphan(provider, secret)
        if (
            outcome is False
            or not live()
            or not self._store.purge(self._store.path(*key))
        ):
            return "pending"
        self._audit(key, provider, outcome)
        return "cleaned"

    def _identity_holds(self, key: Key, payload: dict[str, Any]) -> bool:
        """The payload names this installation, the path's version and a secret."""
        return (
            payload.get("deployment_id") == self._store.deployment_id
            and payload.get("credential_id") == str(key[0])
            and payload.get("version") == key[1]
            and isinstance(payload.get("secret"), str)
        )

    def _provider(self, payload: dict[str, Any]) -> RowMapping | None:
        """The restored database's provider, only if its endpoint is the same."""
        try:
            provider_id = UUID(str(payload.get("provider_id")))
        except ValueError:
            return None
        with self._engine.connect() as connection:
            provider = (
                connection.execute(
                    sa.select(ai_provider).where(ai_provider.c.id == provider_id)
                )
                .mappings()
                .first()
            )
        if provider is None:
            return None
        if endpoint_fingerprint(provider) != payload.get("endpoint_fingerprint"):
            return None
        return provider

    def _audit(self, key: Key, provider: RowMapping, outcome: bool | None) -> None:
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


__all__ = ["OrphanCleaner", "OrphanWorkflow"]
