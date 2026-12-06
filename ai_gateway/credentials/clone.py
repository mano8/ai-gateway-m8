"""
The credential side of ``clone-init`` (``T34d``, C-14, D-43).

A copied ``ai_db`` carries its source's credential versions: envelopes wrapped
under the source's KEK (or transit key) with fingerprints under the source's
fingerprint key, or, on the ``vault`` KV backend, locators of paths in the
source's ``<deployment_id>`` namespace. None of it is the clone's to use, and
the clone must never touch the source's Vault paths or provider files. In the
caller's audited transaction, :func:`clear_copied`:

* aborts every prepared, uncommitted version (``aborted_at``): its write
  belongs to the source, and the clone's prepare recovery never sees it;
* applies the D-43 (l) material-loss transition
  (:mod:`~ai_gateway.credentials.material_loss`, reason ``clone_init``) to
  every version whose material was live. ``material_lost_at`` is set, so the
  clone never reads or destroys the version; on the ``vault`` backend it
  therefore never deletes the source's path either (a destroyed row's
  ``kv_path`` would be purged, a lost row's never is). Every remote-artifact
  row is parked as ``manual_cleanup_required (material_lost)`` — those of
  the versions this marks at once, then any other copied row not already
  there — a terminal state for the scheduler: no secret remains to prove
  anything with, so the clone never deletes a provider file of the source,
  and only ``accept-residual`` closes the row;
* clears every envelope and fingerprint column of every version, so the
  clone holds **no copied material**. ``kv_path`` is identity and stays:
  it names a path outside the clone's namespace, which nothing on the clone
  lists, reads or deletes;
* makes every credential that is not ``deleted`` ``reprovision_required``
  (a ``provisioning`` credential with nothing committed is closed as
  ``deleted``, as prepare recovery would), its bindings following. Its
  owner re-enters the key with ``:rotate``.

:func:`source_kek_fingerprints` reads, before anything is cleared, which KEKs
wrapped the copied rows: ``clone-init`` refuses a clone configured with any
of them, and records them in ``ai_installation.source_kek_fingerprint``.
"""

from __future__ import annotations

from typing import Final

import sqlalchemy as sa
from ai_sdk_m8.schemas.management import CredentialStatus, RemoteArtifactStatus
from sqlalchemy import Connection

from ai_gateway.controllers.audit import Actor, AuditedTransaction
from ai_gateway.controllers.bindings import sync_credential_status
from ai_gateway.db_models.artifacts import ai_provider_remote_artifact
from ai_gateway.db_models.credentials import ai_credential
from ai_gateway.installation import kek_label

# Only this package may import the version table (TID251, ``ruff.toml`` here).
from ai_gateway.db_models.credential_version import ai_credential_version  # noqa: TID251

from .database import MATERIAL_COLUMNS
from .material_loss import MATERIAL_LOST, mark_lost, scope_of, set_status

_C, _V, _A = ai_credential, ai_credential_version, ai_provider_remote_artifact

#: The audit reason of every change ``clone-init`` makes to a credential.
REASON: Final = "clone_init"

_DELETED: Final = CredentialStatus.DELETED.value
_REPROVISION: Final = CredentialStatus.REPROVISION_REQUIRED.value


def source_kek_fingerprints(connection: Connection) -> frozenset[str]:
    """Every KEK the copied envelopes were wrapped under (:func:`kek_label`)."""
    rows = connection.execute(
        sa.select(_V.c.kek_provider, _V.c.kek_key_id, _V.c.kek_key_version)
        .where(_V.c.ciphertext.is_not(None))
        .distinct()
    )
    return frozenset(kek_label(*row) for row in rows)


def _live() -> sa.ColumnElement[bool]:
    """Committed material the source could still read: the transition's predicate."""
    return sa.and_(
        _V.c.material_committed_at.is_not(None),
        _V.c.material_destroyed_at.is_(None),
        _V.c.material_lost_at.is_(None),
        _V.c.aborted_at.is_(None),
    )


def _abort_prepared(c: Connection) -> int:
    return int(
        c.execute(
            sa.update(_V)
            .where(_V.c.material_committed_at.is_(None), _V.c.aborted_at.is_(None))
            .values(aborted_at=sa.func.now())
        ).rowcount
    )


def _clear_material(c: Connection) -> int:
    held = sa.or_(*(_V.c[column].is_not(None) for column in MATERIAL_COLUMNS))
    return int(
        c.execute(
            sa.update(_V)
            .where(held)
            .values(**{column: None for column in MATERIAL_COLUMNS})
        ).rowcount
    )


def _park_rest(c: Connection) -> int:
    """
    Park every copied artifact row the transition did not reach.

    Its version was already lost or never live; each status's move is in
    the D-43 table ((l) for ``uploading`` and ``active``).
    """
    parked = sa.and_(
        _A.c.status == RemoteArtifactStatus.MANUAL_CLEANUP_REQUIRED.value,
        _A.c.status_reason == MATERIAL_LOST,
    )
    return int(
        c.execute(
            sa.update(_A)
            .where(~parked)
            .values(
                status=RemoteArtifactStatus.MANUAL_CLEANUP_REQUIRED.value,
                status_reason=MATERIAL_LOST,
                next_attempt_at=sa.func.now(),
            )
        ).rowcount
    )


def _committed(c: Connection) -> set[object]:
    return set(
        c.execute(
            sa.select(_V.c.credential_id)
            .where(_V.c.material_committed_at.is_not(None))
            .distinct()
        ).scalars()
    )


def _reset_credentials(tx: AuditedTransaction, actor: Actor) -> dict[str, int]:
    """Every credential not ``deleted`` (nor already) ``reprovision_required``."""
    c = tx.connection
    committed = _committed(c)
    rows = (
        c.execute(
            sa.select(_C)
            .where(_C.c.status.not_in([_DELETED, _REPROVISION]))
            .order_by(_C.c.id)
            .with_for_update()
        )
        .mappings()
        .all()
    )
    counts = {"reprovision_required": 0, "deleted": 0}
    for row in rows:
        unprovisioned = (
            row["status"] == CredentialStatus.PROVISIONING.value
            and row["id"] not in committed
        )
        after = _DELETED if unprovisioned else _REPROVISION
        change = set_status(c, row, after)
        metadata = {
            "reason": REASON,
            **change,
            "bindings_changed": sync_credential_status(c, row["id"]),
        }
        tx.credential(
            actor, "credential.clone_init", row["id"], scope_of(row), metadata
        )
        counts["deleted" if unprovisioned else "reprovision_required"] += 1
    return counts


def clear_copied(tx: AuditedTransaction, actor: Actor) -> dict[str, int]:
    """Run the steps of the module docstring; the counts."""
    c = tx.connection
    aborted = _abort_prepared(c)
    live = _live()
    keys = c.execute(
        sa.select(_V.c.credential_id, _V.c.version)
        .where(live)
        .order_by(_V.c.credential_id, _V.c.version)
    ).all()
    marked = [
        lost
        for key in keys
        if (lost := mark_lost(tx, actor, (key[0], key[1]), live, reason=REASON))
        is not None
    ]
    parked = sum(len(lost.parked) for lost in marked) + _park_rest(c)
    cleared = _clear_material(c)
    reset = _reset_credentials(tx, actor)
    return {
        "versions_aborted": aborted,
        "versions_lost": len(marked),
        "versions_cleared": cleared,
        "artifacts_parked": parked,
        "credentials_reprovision_required": (
            sum(lost.reprovisioned for lost in marked) + reset["reprovision_required"]
        ),
        "credentials_deleted": reset["deleted"],
    }


__all__ = ["REASON", "clear_copied", "source_kek_fingerprints"]
