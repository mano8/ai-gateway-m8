"""
The published profile view (D-11): what readers and ``profiles:read`` clients see.

A profile is published once it has a global binding whose model gives it an
identity. The view carries keys, capability, dimensions and identities only —
never a credential, a provider or its ``base_url``.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from ai_sdk_m8.schemas import AiErrorCode, Capability, ProfilePublic
from ai_sdk_m8.schemas.management import ScopeType
from sqlalchemy import Connection

from ai_gateway.core.errors import GatewayError
from ai_gateway.core.identities import embedding_space_id
from ai_gateway.db_models.registry import (
    ai_model,
    ai_profile,
    ai_profile_binding,
    ai_profile_revision,
)

from .registry import CURRENT_REVISION, Row


def _public(row: Row) -> ProfilePublic:
    capability = Capability(row["capability"])
    view: dict[str, object] = {
        "profile_key": row["profile_key"],
        "capability": capability,
        "revision": row["current_revision"],
        "enabled": row["enabled"],
        "identity_assurance": row["identity_assurance"],
    }
    if capability is Capability.EMBEDDING:
        view["dimensions"] = row["dimensions"]
        view["embedding_space_id"] = embedding_space_id(
            row["provider_id"],
            row["external_model_id"],
            row["model_revision"],
            row["dimensions"],
            row["execution_config_hash"],
        )
    if capability is Capability.OCR:
        view["ocr_execution_identity"] = row["execution_identity"]
    return ProfilePublic.model_validate(view)


def _published(connection: Connection, key: str | None = None) -> Sequence[Row]:
    binding = ai_profile_binding
    statement = (
        sa.select(
            ai_profile.c.profile_key,
            ai_profile.c.capability,
            ai_profile.c.enabled,
            ai_profile.c.current_revision,
            ai_profile_revision.c.execution_config_hash,
            ai_model.c.provider_id,
            ai_model.c.external_model_id,
            ai_model.c.model_revision,
            ai_model.c.dimensions,
            ai_model.c.identity_assurance,
            ai_model.c.execution_identity,
        )
        .join(ai_profile_revision, CURRENT_REVISION)
        .join(
            binding,
            sa.and_(
                binding.c.profile_id == ai_profile.c.id,
                binding.c.scope_type == ScopeType.GLOBAL.value,
            ),
        )
        .join(ai_model, ai_model.c.id == binding.c.model_id)
        .order_by(ai_profile.c.profile_key)
    )
    if key is not None:
        statement = statement.where(ai_profile.c.profile_key == key)
    return connection.execute(statement).mappings().all()


def list_public_profiles(connection: Connection) -> list[ProfilePublic]:
    """
    Every published profile: one with a global binding, whose model gives it
    an identity. Keys, capability, dimensions and identities only — never a
    credential, a provider or its ``base_url``.
    """
    return [_public(row) for row in _published(connection)]


def get_public_profile(connection: Connection, profile_key: str) -> ProfilePublic:
    """One published profile; ``profile_unknown`` when there is none."""
    rows = _published(connection, profile_key)
    if not rows:
        raise GatewayError(AiErrorCode.PROFILE_UNKNOWN)
    return _public(rows[0])


__all__ = ["get_public_profile", "list_public_profiles"]
