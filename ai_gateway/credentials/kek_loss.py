"""
Recovery from a lost KEK generation or transit key version (``T34b``, D-23, D-43).

Restoring the KEK backup is the first remedy: this command **loses every
key under the generation**. Without that backup, nothing else can run:
every web and scheduler process refuses to start while a version row holds
material under a generation it does not hold, and a credential delete is
logical, so the rows stay. The operator, with every gateway and scheduler
process stopped, runs from ``ai-migrate``'s environment::

    python -m ai_gateway.credentials material-lost \\
        --kek-generation <v> --confirm <AI_DEPLOYMENT_ID> [--dry-run]
    python -m ai_gateway.credentials material-lost \\
        --transit-version <n> --confirm <AI_DEPLOYMENT_ID> [--dry-run]

It refuses (exit ``1``):

* without ``--confirm`` naming the configured ``AI_DEPLOYMENT_ID``, or when
  the database records another installation;
* while a scheduler lease is live (:func:`~ai_gateway.scheduler.lease.live_leases`
  — an orderly stop releases it, a killed process's lease runs out within a
  minute);
* for a generation no version row was ever wrapped under;
* for a generation the configured KEK still opens
  (:meth:`~ai_gateway.credentials.database.DatabaseCredentialStore.still_readable`;
  with ``vault_transit`` the probe must pass and no row may unwrap — so a
  transit run needs the gateway's Vault AppRole files).

Then, in **one audited transaction**, every version whose data key is
wrapped under that generation takes the material-loss transition of
:mod:`~ai_gateway.credentials.material_loss`, with reason ``kek_lost``:
``material_lost_at``, its remote artifacts parked as
``manual_cleanup_required (material_lost)``, a lost current version making
its credential ``reprovision_required``, one ``credential.material_lost``
audit row per version, and the operator's ``credentials.material_lost``
admin row. Once it commits, the ``credential_material_lost`` alert fires per
version. Lost versions need no key any more, so the replicas start; each
owner re-enters a key (``:rotate``) to make a credential usable again.

The output is counts only. A second run changes nothing; ``--dry-run``
takes every refusal and reports the counts it would change, then rolls back.
The ``vault`` KV backend has no KEK (exit ``2``): its loss path is
``restore reconcile --vault``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy import Connection, Engine

from ai_gateway.controllers.audit import Actor, AuditedTransaction
from ai_gateway.db_models.installation import ai_installation

# Only this package may import the version table (TID251, ``ruff.toml`` here).
from ai_gateway.db_models.credential_version import ai_credential_version  # noqa: TID251
from ai_gateway.scheduler.lease import live_leases

from .database import DatabaseCredentialStore
from .kek import KekError
from .material_loss import Lost, mark_lost, report_lost
from .vault import TRANSIT_PREFIX

_V = ai_credential_version

_OPERATOR: Final = Actor("operator")

#: The audit reason of every version this command marks.
REASON: Final = "kek_lost"


class LossRefused(RuntimeError):
    """The command will not run; the message says why (never a key)."""


@dataclass(frozen=True)
class LostGeneration:
    """A KEK generation as the version rows name it."""

    provider: str
    version: str

    @classmethod
    def local(cls, label: str) -> LostGeneration:
        """A ``local`` KEK generation label (``kek_key_version``)."""
        return cls("local", label)

    @classmethod
    def transit(cls, number: int) -> LostGeneration:
        """A ``vault_transit`` key version number."""
        return cls("vault_transit", f"{TRANSIT_PREFIX}{number}")

    def rows(self) -> sa.ColumnElement[bool]:
        """Every version whose data key this generation wrapped."""
        return sa.and_(
            _V.c.kek_provider == self.provider,
            _V.c.kek_key_version == self.version,
            _V.c.ciphertext.is_not(None),
        )

    def unlost(self) -> sa.ColumnElement[bool]:
        """Those not yet marked lost: the transition's ``live`` predicate."""
        return sa.and_(self.rows(), _V.c.material_lost_at.is_(None))


def _refusal(
    connection: Connection,
    store: DatabaseCredentialStore,
    generation: LostGeneration,
    *,
    confirm: str | None,
    deployment_id: UUID,
) -> str | None:
    """Why the command must not run, or ``None``."""
    if confirm != str(deployment_id):
        return "--confirm must name this installation's AI_DEPLOYMENT_ID"
    recorded = connection.execute(sa.select(ai_installation.c.deployment_id)).scalar()
    if recorded != deployment_id:
        return "AI_DEPLOYMENT_ID differs from the installation recorded in the database"
    running = live_leases(connection)
    if running:
        return (
            "a scheduler lease is live (jobs: "
            f"{', '.join(running)}); stop every gateway and scheduler process first"
        )
    if connection.execute(sa.select(sa.exists().where(generation.rows()))).scalar():
        try:
            if store.still_readable(
                connection, generation.provider, generation.version
            ):
                return "the configured KEK still opens this generation: it is not lost"
        except KekError:
            return "the KEK probe failed: nothing can be concluded while it fails"
        return None
    return "no credential version was ever wrapped under this generation"


def _transition(
    tx: AuditedTransaction, generation: LostGeneration
) -> tuple[dict[str, int], list[Lost]]:
    """Mark every unlost version of the generation; the counts and the marks."""
    unlost = generation.unlost()
    keys = tx.connection.execute(
        sa.select(_V.c.credential_id, _V.c.version)
        .where(unlost)
        .order_by(_V.c.credential_id, _V.c.version)
    ).all()
    marked = [
        lost
        for key in keys
        if (lost := mark_lost(tx, _OPERATOR, (key[0], key[1]), unlost, reason=REASON))
        is not None
    ]
    return {
        "versions_lost": len(marked),
        "credentials_affected": len({lost.credential_id for lost in marked}),
        "credentials_reprovision_required": sum(lost.reprovisioned for lost in marked),
        "artifacts_parked": sum(len(lost.parked) for lost in marked),
    }, marked


def declare_lost(
    engine: Engine,
    store: DatabaseCredentialStore,
    generation: LostGeneration,
    *,
    confirm: str | None,
    deployment_id: UUID,
    dry_run: bool = False,
) -> dict[str, int]:
    """
    Run the command (module docstring); the counts it changed (or would).

    Raises :class:`LossRefused` when a precondition fails.
    """
    with engine.connect() as connection, connection.begin() as transaction:
        refused = _refusal(
            connection, store, generation, confirm=confirm, deployment_id=deployment_id
        )
        if refused is not None:
            raise LossRefused(refused)
        tx = AuditedTransaction(connection)
        counts, marked = _transition(tx, generation)
        if dry_run:
            transaction.rollback()
            return counts
        tx.admin(
            _OPERATOR,
            "credentials.material_lost",
            "credential_store",
            None,
            {
                "kek_provider": generation.provider,
                "kek_key_version": generation.version,
                "reason": REASON,
                **counts,
            },
        )
    tx.emit()
    for lost in marked:
        report_lost(lost)
    return counts


__all__ = ["REASON", "LossRefused", "LostGeneration", "declare_lost"]
