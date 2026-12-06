"""
``clone-init``: make a copied ``ai_db`` a new installation (``T34d``, C-14).

A copy of a deployment (staging from production, a migrated host kept beside
the old one) is started with a **new** ``AI_DEPLOYMENT_ID``, a new KEK (or a
new transit key and AppRole) and a new receipt seed. Until this command ran,
every web and scheduler start refuses it (the recorded id differs) and so
does ``ai-migrate``'s ``init``. The operator, with every gateway and
scheduler process stopped, runs from ``ai-migrate``'s environment::

    python -m ai_gateway.installation clone-init \\
        --confirm-source <recorded AI_DEPLOYMENT_ID> \\
        --source-receipt-kid <the source's AI_EXECUTION_RECEIPT_KID | none> \\
        [--dry-run]

It refuses (exit ``1``) unless:

* the database records an installation, the configured id differs from it
  (and from the id it was itself cloned from), and ``--confirm-source``
  names it;
* no scheduler lease is live (a copied lease runs out within a minute);
* no configured KEK generation or transit key wrapped a copied row, and the
  configured receipt ``kid`` is not the source's.

Then, in **one audited transaction**:

1. the copied credentials (:mod:`ai_gateway.credentials.clone`): prepared
   writes aborted, every live version through the material-loss transition
   (reason ``clone_init``), every artifact row parked as
   ``manual_cleanup_required (material_lost)``, every envelope and
   fingerprint cleared, every credential not ``deleted``
   ``reprovision_required``;
2. the source's in-flight work, each item named so it can be reviewed:

   * ``ai_execution`` rows ``receiving``, ``spooled`` and ``pending`` →
     ``abandoned`` (their reservations refunded), ``dispatching`` →
     ``charged_uncertain`` (never refunded), each vacating its client's
     slot after the counters are recounted from the live rows;
   * every spool reservation released without touching a file: the files
     are on the source's spool volume, never the clone's;
     ``ai_spool_capacity.reserved_bytes`` is ``0``;
   * ``ai_job_context_use`` emptied: those single-use rows are the source's
     contexts, whose audience is not the clone's (``context_invalid`` here);
   * ``ai_restore_state`` cleared: ``clone-init`` is not a restore;
   * every ``ai_scheduler_lease`` released and its last success forgotten
     (the ``epoch`` stays: it never moves back);
3. ``ai_installation``: ``cloned_from`` the recorded id, the source's KEK
   fingerprint and receipt ``kid``, then the new ``deployment_id``.

From then on every start of the clone also refuses a KEK or receipt key that
is the source's (:func:`ai_gateway.installation.check_clone_keys`). Vault KV
listing and reconciliation follow the new id's ``<deployment_id>``
namespace, the sweeper the new id's file prefix. ``--dry-run`` takes every
refusal and reports the counts, then rolls back. The output is counts only.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Final
from uuid import UUID

import sqlalchemy as sa
from ai_sdk_m8.schemas import AiErrorCode
from sqlalchemy import Connection, Engine

from ai_gateway.controllers.audit import Actor, AuditedTransaction
from ai_gateway.credentials.clone import clear_copied, source_kek_fingerprints
from ai_gateway.db_models._common import ExecutionStatus
from ai_gateway.db_models.accounting import (
    ai_client_occupancy,
    ai_execution,
    ai_job_context_use,
    ai_spool_capacity,
)
from ai_gateway.db_models.installation import (
    ai_installation,
    ai_restore_state,
    ai_scheduler_lease,
)
from ai_gateway.execution.settlement import close
from ai_gateway.installation import CloneKeys
from ai_gateway.scheduler.lease import live_leases

logger = logging.getLogger(__name__)

_E, _O, _I = ai_execution, ai_client_occupancy, ai_installation
_R, _L = ai_restore_state, ai_scheduler_lease

_OPERATOR: Final = Actor("operator")

#: Why a copied in-flight row ends: its context was minted for the source.
_ERROR: Final = AiErrorCode.CONTEXT_INVALID

_UNDISPATCHED: Final = (
    ExecutionStatus.RECEIVING.value,
    ExecutionStatus.SPOOLED.value,
    ExecutionStatus.PENDING.value,
)


class CloneRefused(RuntimeError):
    """The command will not run; the message says why (never a key)."""


@dataclass(frozen=True)
class CloneRequest:
    """What the operator asked for, and what this process is configured with."""

    deployment_id: UUID
    confirm_source: str | None
    source_receipt_kid: str | None
    keys: CloneKeys


def _refusal(
    connection: Connection, request: CloneRequest, source_kek: frozenset[str]
) -> str | None:
    """Why the command must not run, or ``None``."""
    recorded = connection.execute(
        sa.select(_I.c.deployment_id, _I.c.cloned_from).with_for_update()
    ).first()
    if recorded is None:
        return "the database records no installation: there is nothing to clone"
    source, grandparent = recorded
    if request.deployment_id == source:
        return (
            "AI_DEPLOYMENT_ID equals the recorded installation: a clone needs a "
            "new id (moving a deployment keeps its id and needs no clone-init)"
        )
    if request.deployment_id == grandparent:
        return "AI_DEPLOYMENT_ID is the id this database was itself cloned from"
    if request.confirm_source != str(source):
        return "--confirm-source must name the installation recorded in the database"
    running = live_leases(connection)
    if running:
        return (
            f"a scheduler lease is live (jobs: {', '.join(running)}); stop every "
            "gateway and scheduler process first (a copied lease runs out within "
            "a minute)"
        )
    return request.keys.shared_with(source_kek, request.source_receipt_kid)


def _close_in_flight(c: Connection) -> dict[str, int]:
    """Step 2's executions, counters and spool reservations."""
    live = sa.select(sa.func.count()).where(
        _E.c.client_scope_id == _O.c.client_id, _E.c.occupancy_released_at.is_(None)
    )
    c.execute(sa.update(_O).values(occupied=live.scalar_subquery()))
    abandoned = close(
        c,
        _E.c.status.in_(_UNDISPATCHED),
        status=ExecutionStatus.ABANDONED,
        error=_ERROR,
    )
    uncertain = close(
        c,
        _E.c.status == ExecutionStatus.DISPATCHING.value,
        status=ExecutionStatus.CHARGED_UNCERTAIN,
        error=_ERROR,
    )
    held = sa.or_(
        _E.c.cleanup_pending.is_(True), _E.c.spool_bytes_reserved.is_not(None)
    )
    released = c.execute(
        sa.select(
            sa.func.count(), sa.func.coalesce(sa.func.sum(_E.c.spool_bytes_reserved), 0)
        ).where(held)
    ).one()
    c.execute(
        sa.update(_E)
        .where(held)
        .values(
            cleanup_pending=False, spool_bytes_reserved=None, updated_at=sa.func.now()
        )
    )
    c.execute(sa.update(ai_spool_capacity).values(reserved_bytes=0))
    return {
        "executions_abandoned": len(abandoned),
        "executions_charged_uncertain": len(uncertain),
        "spools_released": int(released[0]),
        "spool_bytes_released": int(released[1]),
    }


def _reset_state(c: Connection) -> dict[str, int]:
    """Step 2's single-use rows, restore state and leases."""
    contexts = c.execute(sa.delete(ai_job_context_use)).rowcount
    restore = c.execute(
        sa.update(_R)
        .where(_R.c.detected_at.is_not(None))
        .values({column.name: None for column in _R.columns if column.name != "id"})
    ).rowcount
    leases = c.execute(
        sa.update(_L).values(
            holder=None,
            holder_token=None,
            lease_until=sa.text("'1970-01-01 00:00:00+00'"),
            last_success_at=None,
        )
    ).rowcount
    return {
        "job_contexts_cleared": int(contexts),
        "restore_state_cleared": int(restore),
        "scheduler_leases_released": int(leases),
    }


def clone_init(
    engine: Engine, request: CloneRequest, *, dry_run: bool = False
) -> dict[str, object]:
    """
    Run the command (module docstring); the counts it changed (or would).

    Raises :class:`CloneRefused` when a precondition fails.
    """
    with engine.connect() as connection, connection.begin() as transaction:
        source_kek = source_kek_fingerprints(connection)
        refused = _refusal(connection, request, source_kek)
        if refused is not None:
            raise CloneRefused(refused)
        source = connection.execute(sa.select(_I.c.deployment_id)).scalar_one()
        tx = AuditedTransaction(connection)
        counts: dict[str, object] = {
            **clear_copied(tx, _OPERATOR),
            **_close_in_flight(connection),
            **_reset_state(connection),
        }
        if dry_run:
            transaction.rollback()
            return counts
        connection.execute(
            sa.update(_I).values(
                deployment_id=request.deployment_id,
                cloned_from=source,
                source_kek_fingerprint=",".join(sorted(source_kek)) or None,
                source_receipt_kid=request.source_receipt_kid,
            )
        )
        tx.admin(
            _OPERATOR,
            "installation.clone_init",
            "installation",
            None,
            {
                "cloned_from": str(source),
                "deployment_id": str(request.deployment_id),
                "source_kek_fingerprint": sorted(source_kek),
                "source_receipt_kid": request.source_receipt_kid,
                **counts,
            },
        )
    tx.emit()
    logger.warning(
        "installation.clone_init %s",
        json.dumps({"cloned_from": str(source), **counts}, sort_keys=True),
    )
    return counts


__all__ = ["CloneRefused", "CloneRequest", "clone_init"]
