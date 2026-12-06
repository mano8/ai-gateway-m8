"""
The installation identity (C-14 ``AI_DEPLOYMENT_ID``).

``ai_installation`` holds one row: the UUID generated once per installation,
which namespaces Vault paths, job-context audiences and receipts. The
``ai-migrate`` one-shot writes it after ``alembic upgrade head`` as the schema
owner (``python -m ai_gateway.installation init``); the runtime role can only
read it. Every web and scheduler start refuses an ``AI_DEPLOYMENT_ID`` that
differs from the recorded one, and a database with no recorded installation.

A copy of a deployment becomes a new installation only through
``python -m ai_gateway.installation clone-init`` (:mod:`ai_gateway.clone_init`,
``T34d``). It records ``cloned_from`` and the source's KEK fingerprint and
receipt ``kid``; from then on every start of the clone also refuses a KEK or
receipt key that is the source's (:func:`check_clone_keys`).
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final
from uuid import UUID

from sqlalchemy import Connection, Engine, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ai_gateway.db_models.accounting import ai_spool_capacity
from ai_gateway.db_models.installation import ai_installation, ai_restore_state

if TYPE_CHECKING:  # pragma: no cover
    from ai_gateway.core.config import Settings

logger = logging.getLogger(__name__)

#: A receipt ``kid``: unpadded base64url of 16 bytes (C-03).
_KID: Final = re.compile(r"[A-Za-z0-9_-]{22}")

#: What ``--source-receipt-kid`` takes when the source signed no receipt.
NO_RECEIPT_KEY: Final = "none"


class InstallationError(RuntimeError):
    """The database records no installation, or a different one."""


def init_installation(
    connection: Connection, deployment_id: UUID, spool_max_bytes: int
) -> bool:
    """
    Record ``deployment_id`` once, or verify it; seed the single-row tables.

    Returns ``True`` when the installation row was created by this call.
    Raises :class:`InstallationError` when a different id is recorded.
    """
    recorded = connection.execute(
        select(ai_installation.c.deployment_id).with_for_update()
    ).scalar_one_or_none()
    created = recorded is None
    if created:
        connection.execute(
            insert(ai_installation).values(id=1, deployment_id=deployment_id)
        )
    elif recorded != deployment_id:
        raise InstallationError(
            "AI_DEPLOYMENT_ID differs from the installation recorded in the "
            "database; an installation id is never rotated (a copy of a "
            "deployment runs clone-init first)"
        )
    connection.execute(
        pg_insert(ai_spool_capacity)
        .values(id=1, max_bytes=spool_max_bytes)
        .on_conflict_do_update(
            index_elements=["id"], set_={"max_bytes": spool_max_bytes}
        )
    )
    connection.execute(
        pg_insert(ai_restore_state).values(id=1).on_conflict_do_nothing()
    )
    return created


def recorded_deployment_id(engine: Engine) -> UUID | None:
    """The recorded installation id, read-only, or ``None``."""
    with engine.connect() as connection:
        value: UUID | None = connection.execute(
            select(ai_installation.c.deployment_id)
        ).scalar_one_or_none()
    return value


def check_installation(engine: Engine, deployment_id: UUID) -> None:
    """Raise unless the database records exactly ``deployment_id``."""
    recorded = recorded_deployment_id(engine)
    if recorded is None:
        raise InstallationError(
            "the database records no installation; run the ai-migrate one-shot"
        )
    if recorded != deployment_id:
        raise InstallationError(
            "AI_DEPLOYMENT_ID differs from the installation recorded in the database"
        )


# --- the keys a clone must not share with its source ------------------------------------


def kek_label(provider: str, key_id: str | None, version: str) -> str:
    """
    One KEK's fingerprint, as a version row names it.

    A ``local`` generation is its ``kek_key_version`` (a purpose-tagged
    digest prefix of the key); a ``vault_transit`` key is its key name, since
    every transit key's versions are numbered from 1.
    """
    if provider == "vault_transit":
        return f"vault_transit:{key_id}"
    return f"local:{version}"


def _labels(recorded: str | None) -> frozenset[str]:
    return frozenset(label for label in (recorded or "").split(",") if label)


@dataclass(frozen=True)
class CloneKeys:
    """This process's KEK fingerprints and receipt ``kid``."""

    kek: frozenset[str]
    receipt_kid: str | None

    @classmethod
    def configured(cls, settings: Settings) -> CloneKeys:
        """
        From the settings: every configured KEK generation, or the transit
        key; none on the ``vault`` KV backend. The receipt ``kid`` is the one
        the seed derives (web) or ``AI_EXECUTION_RECEIPT_KID`` (the
        scheduler and ``ai-migrate`` hold no seed).
        """
        kek: frozenset[str] = frozenset()
        if settings.AI_CREDENTIAL_STORAGE_BACKEND != "vault":
            if settings.AI_CREDENTIAL_KEK_PROVIDER == "vault_transit":
                kek = frozenset(
                    {kek_label("vault_transit", settings.AI_VAULT_TRANSIT_KEY, "")}
                )
            else:
                keys = (settings.kek, *settings.previous_keks)
                kek = frozenset(
                    kek_label("local", None, key.version("kek"))
                    for key in keys
                    if key is not None
                )
        return cls(kek, settings.receipt_kid or settings.AI_EXECUTION_RECEIPT_KID)

    def shared_with(
        self, source_kek: frozenset[str], source_receipt_kid: str | None
    ) -> str | None:
        """Which key this process shares with a source, or ``None``."""
        shared = sorted(self.kek & source_kek)
        if shared:
            return (
                f"the configured KEK is the source's ({', '.join(shared)}): a "
                "clone needs a new KEK, or a new transit key and AppRole"
            )
        if self.receipt_kid is not None and self.receipt_kid == source_receipt_kid:
            return (
                f"the configured receipt kid {self.receipt_kid} is the source's: "
                "a clone needs a new receipt seed"
            )
        return None


def check_clone_keys(engine: Engine, keys: CloneKeys) -> None:
    """On a clone, raise when ``keys`` share a KEK or receipt key with its source."""
    with engine.connect() as connection:
        row = connection.execute(
            select(
                ai_installation.c.cloned_from,
                ai_installation.c.source_kek_fingerprint,
                ai_installation.c.source_receipt_kid,
            )
        ).first()
    if row is None or row.cloned_from is None:
        return
    shared = keys.shared_with(
        _labels(row.source_kek_fingerprint), row.source_receipt_kid
    )
    if shared is not None:
        raise InstallationError(f"this installation is a clone, and {shared}")


# --- the command ------------------------------------------------------------------------


def _receipt_kid(value: str) -> str:
    if value == NO_RECEIPT_KEY or _KID.fullmatch(value):
        return value
    raise argparse.ArgumentTypeError(
        f"a receipt kid is 22 base64url characters, or {NO_RECEIPT_KEY!r}"
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m ai_gateway.installation")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    clone = commands.add_parser("clone-init")
    clone.add_argument("--confirm-source", required=True)
    clone.add_argument("--source-receipt-kid", required=True, type=_receipt_kid)
    clone.add_argument("--dry-run", action="store_true")
    return parser


def _init() -> int:
    from ai_gateway.core.config import settings  # noqa: PLC0415
    from ai_gateway.core.deps import engine  # noqa: PLC0415

    try:
        with engine._engine.begin() as connection:
            created = init_installation(
                connection, settings.AI_DEPLOYMENT_ID, settings.AI_OCR_SPOOL_MAX_BYTES
            )
    except InstallationError as exc:
        logger.error("%s", exc)
        return 1
    logger.info("installation %s", "recorded" if created else "verified")
    return 0


def _clone_init(args: argparse.Namespace) -> int:
    from ai_gateway.clone_init import CloneRefused, CloneRequest, clone_init  # noqa: PLC0415
    from ai_gateway.core.config import settings  # noqa: PLC0415
    from ai_gateway.core.deps import engine  # noqa: PLC0415

    source_kid = args.source_receipt_kid
    request = CloneRequest(
        deployment_id=settings.AI_DEPLOYMENT_ID,
        confirm_source=args.confirm_source,
        source_receipt_kid=None if source_kid == NO_RECEIPT_KEY else source_kid,
        keys=CloneKeys.configured(settings),
    )
    try:
        counts = clone_init(engine._engine, request, dry_run=args.dry_run)
    except CloneRefused as refused:
        logger.error("clone-init refused: %s", refused)
        return 1
    print(json.dumps({"dry_run": args.dry_run, **counts}, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    """
    ``python -m ai_gateway.installation init | clone-init ...`` (schema owner).

    Exit ``0`` when done, ``1`` when refused, ``2`` on a usage error.
    """
    try:
        args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as stop:
        return int(stop.code or 0)
    if args.command == "init":
        return _init()
    return _clone_init(args)


__all__ = [
    "NO_RECEIPT_KEY",
    "CloneKeys",
    "InstallationError",
    "check_clone_keys",
    "check_installation",
    "init_installation",
    "kek_label",
    "main",
    "recorded_deployment_id",
]

if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
