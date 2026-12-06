"""
The material-loss transition (D-43 (l)), shared by every path that loses a version.

A committed version whose material can no longer be read — its Vault KV path
gone (:mod:`~ai_gateway.credentials.kv_reconcile`), or its data key wrapped
under a KEK generation that is lost (:mod:`~ai_gateway.credentials.kek_loss`)
— takes one transition, inside the caller's audited transaction:

* ``material_lost_at`` is set (never ``material_destroyed_at``: the material
  was not destroyed, it became unreadable);
* every remote-artifact row referencing the version moves at once to
  ``manual_cleanup_required`` with reason ``material_lost`` (D-43 (l)): no
  secret can prove a provider file gone any more;
* a lost **current** version makes an ``active``, ``invalid`` or
  ``reconfirm_required`` credential ``reprovision_required``, and its bindings
  follow; a ``disabled`` credential stays the owner's stop;
* one ``credential.material_lost`` audit row per version.

Once the transaction commits, :func:`report_lost` raises the
``credential_material_lost`` alert: the ``ai_credential_material_lost``
counter and a warning log event per version, never a secret.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Final
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import CredentialStatus, RemoteArtifactStatus
from sqlalchemy import RowMapping

from ai_gateway.controllers.audit import Actor, AuditedTransaction
from ai_gateway.controllers.bindings import sync_credential_status
from ai_gateway.core.metrics import CREDENTIAL_MATERIAL_LOST
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.credentials import ai_credential

# Only this package may import the version table (TID251, ``ruff.toml`` here).
from ai_gateway.db_models.credential_version import ai_credential_version  # noqa: TID251

logger = logging.getLogger(__name__)

_C, _V, _A = ai_credential, ai_credential_version, ai_provider_remote_artifact
_S = RemoteArtifactStatus

MATERIAL_LOST: Final = "material_lost"

#: Statuses a lost current version turns into ``reprovision_required``; a
#: ``disabled`` credential stays the owner's stop (re-enabling it is refused
#: while its pointer names lost material).
REPROVISION_FROM: Final = frozenset(
    {
        CredentialStatus.ACTIVE.value,
        CredentialStatus.INVALID.value,
        CredentialStatus.RECONFIRM_REQUIRED.value,
    }
)


@dataclass(frozen=True)
class Lost:
    """One version the transition marked."""

    credential_id: UUID
    version: int
    parked: list[UUID]
    reprovisioned: bool


def scope_of(row: RowMapping | dict[str, Any]) -> dict[str, object]:
    """A credential row's audit scope."""
    return {
        "scope_type": row["scope_type"],
        "tenant_id": row["tenant_id"],
        "owner_user_id": row["owner_user_id"],
    }


def locked(c: sa.Connection, credential_id: UUID) -> RowMapping:
    """The credential row, locked for the transition."""
    return (
        c.execute(sa.select(_C).where(_C.c.id == credential_id).with_for_update())
        .mappings()
        .one()
    )


def set_status(
    c: sa.Connection, credential: RowMapping, after: str
) -> dict[str, object]:
    """Move ``credential`` to ``after``; the audit's ``status`` change."""
    values: dict[str, object] = {"status": after, "updated_at": sa.func.now()}
    if after == CredentialStatus.DELETED.value:
        values["deleted_at"] = sa.func.now()
    c.execute(sa.update(_C).where(_C.c.id == credential["id"]).values(**values))
    return {"status": {"before": credential["status"], "after": after}}


def _park(c: sa.Connection, credential_id: UUID, version: int) -> list[UUID]:
    """D-43 (l): every artifact row of a lost version, ``manual_cleanup_required``."""
    parked = c.execute(
        sa.update(_A)
        .where(
            _A.c.credential_id == credential_id,
            _A.c.credential_version == version,
            sa.or_(
                _A.c.status != _S.MANUAL_CLEANUP_REQUIRED.value,
                _A.c.status_reason.is_distinct_from(MATERIAL_LOST),
            ),
        )
        .values(
            status=_S.MANUAL_CLEANUP_REQUIRED.value,
            status_reason=MATERIAL_LOST,
            next_attempt_at=sa.func.now(),
        )
        .returning(_A.c.id)
    ).all()
    return [artifact_id for (artifact_id,) in parked]


def _reprovision(
    c: sa.Connection, credential: RowMapping, version: int
) -> dict[str, object]:
    """A lost current version makes a usable credential ``reprovision_required``."""
    if (
        credential["current_version"] != version
        or credential["status"] not in REPROVISION_FROM
    ):
        return {}
    change = set_status(c, credential, CredentialStatus.REPROVISION_REQUIRED.value)
    return {**change, "bindings_changed": sync_credential_status(c, credential["id"])}


def mark_lost(
    tx: AuditedTransaction,
    actor: Actor,
    key: tuple[UUID, int],
    live: sa.ColumnElement[bool],
    *,
    reason: str | None = None,
) -> Lost | None:
    """
    The transition for version ``key`` while ``live`` still holds for it.

    ``None`` when the version no longer matches ``live`` (marked meanwhile,
    or never matching). ``reason`` is recorded in the audit row when given.
    """
    credential_id, version = key
    c = tx.connection
    credential = locked(c, credential_id)
    marked = c.execute(
        sa.update(_V)
        .where(_V.c.credential_id == credential_id, _V.c.version == version, live)
        .values(material_lost_at=sa.func.now())
        .returning(_V.c.version)
    ).first()
    if marked is None:
        return None
    parked = _park(c, credential_id, version)
    change = _reprovision(c, credential, version)
    metadata: dict[str, object] = {
        "version": version,
        **({} if reason is None else {"reason": reason}),
        "artifacts_parked": len(parked),
        **change,
    }
    tx.credential(
        actor, "credential.material_lost", credential_id, scope_of(credential), metadata
    )
    return Lost(credential_id, version, parked, bool(change))


def report_lost(lost: Lost) -> None:
    """The ``credential_material_lost`` alert, once the transition committed."""
    credential_id, version, parked = lost.credential_id, lost.version, lost.parked
    CREDENTIAL_MATERIAL_LOST.inc()
    # Logs the credential's id, a version number and a count, never the
    # secret; the rule matches the word "credential" in the event name.
    logger.warning(  # nosemgrep
        "credential_material_lost credential_id=%s version=%s artifacts_parked=%s",
        credential_id,
        version,
        len(parked),
    )
    for artifact_id in parked:
        logger.warning(
            "remote_artifact.manual_cleanup_required artifact_id=%s reason=%s",
            artifact_id,
            MATERIAL_LOST,
        )


__all__ = [
    "MATERIAL_LOST",
    "Lost",
    "REPROVISION_FROM",
    "locked",
    "mark_lost",
    "report_lost",
    "scope_of",
    "set_status",
]
