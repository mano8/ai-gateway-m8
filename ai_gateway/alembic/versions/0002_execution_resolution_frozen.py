"""
The execution trigger freezes the whole resolution (T35a).

Revision ID: 0002_execution_resolution_frozen
Revises: 0001_initial
Create Date: 2026-12-07

``ai_execution_transition`` already refused a change to a recorded
``resolved_credential_version``, ``resolved_provider_id``,
``resolved_model_id``, ``resolved_profile_revision``, ``resolved_boundary``,
the units and the stamps. This revision adds the rest of the resolution to
that set-once block: ``resolved_credential_id``, ``resolved_profile_id``,
``execution_identity`` and ``embedding_space_id`` once set, and
``data_class`` from ``pending`` on (the OCR ``spooled -> pending`` CAS
records the dispatch context's class). ``CREATE OR REPLACE FUNCTION`` only:
the trigger, the table and the data are unchanged. The downgrade restores
the ``0001_initial`` body.
"""

from typing import Sequence, Union

from alembic import op

revision: str = "0002_execution_resolution_frozen"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


FROZEN_RESOLUTION_SQL = """
    CREATE OR REPLACE FUNCTION ai_execution_transition() RETURNS trigger
    LANGUAGE plpgsql AS $$
    BEGIN
        IF TG_OP = 'INSERT' THEN
            IF NOT ((NEW.capability = 'ocr' AND NEW.status = 'receiving')
                    OR (NEW.capability <> 'ocr' AND NEW.status = 'pending')) THEN
                RAISE EXCEPTION 'an execution starts receiving (ocr) or pending' USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.capability IS DISTINCT FROM OLD.capability
           OR NEW.profile_key IS DISTINCT FROM OLD.profile_key
           OR NEW.client_scope_id IS DISTINCT FROM OLD.client_scope_id
           OR NEW.user_scope_id IS DISTINCT FROM OLD.user_scope_id
           OR NEW.tenant_scope_id IS DISTINCT FROM OLD.tenant_scope_id
           OR NEW.jti IS DISTINCT FROM OLD.jti
           OR NEW.issuer IS DISTINCT FROM OLD.issuer
           OR NEW.azp IS DISTINCT FROM OLD.azp
           OR NEW.job_ref IS DISTINCT FROM OLD.job_ref
           OR NEW.attempt IS DISTINCT FROM OLD.attempt
           OR NEW.input_sha256 IS DISTINCT FROM OLD.input_sha256
           OR NEW.input_bytes IS DISTINCT FROM OLD.input_bytes
           OR NEW.ocr_options_hash IS DISTINCT FROM OLD.ocr_options_hash
           OR (OLD.status <> 'receiving'
               AND (NEW.ocr_options IS DISTINCT FROM OLD.ocr_options
                    OR NEW.expected_execution_identity
                       IS DISTINCT FROM OLD.expected_execution_identity))
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'an execution''s binding is immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF (OLD.reserved_units IS NOT NULL
                AND NEW.reserved_units IS DISTINCT FROM OLD.reserved_units)
           OR (OLD.reservation_day IS NOT NULL
                AND NEW.reservation_day IS DISTINCT FROM OLD.reservation_day)
           OR (OLD.resolved_provider_id IS NOT NULL
                AND NEW.resolved_provider_id IS DISTINCT FROM OLD.resolved_provider_id)
           OR (OLD.resolved_boundary IS NOT NULL
                AND NEW.resolved_boundary IS DISTINCT FROM OLD.resolved_boundary)
           OR (OLD.resolved_model_id IS NOT NULL
                AND NEW.resolved_model_id IS DISTINCT FROM OLD.resolved_model_id)
           OR (OLD.resolved_profile_revision IS NOT NULL
                AND NEW.resolved_profile_revision IS DISTINCT FROM OLD.resolved_profile_revision)
           OR (OLD.resolved_credential_version IS NOT NULL
                AND NEW.resolved_credential_version IS DISTINCT FROM OLD.resolved_credential_version)
           OR (OLD.resolved_credential_id IS NOT NULL
                AND NEW.resolved_credential_id IS DISTINCT FROM OLD.resolved_credential_id)
           OR (OLD.resolved_profile_id IS NOT NULL
                AND NEW.resolved_profile_id IS DISTINCT FROM OLD.resolved_profile_id)
           OR (OLD.execution_identity IS NOT NULL
                AND NEW.execution_identity IS DISTINCT FROM OLD.execution_identity)
           OR (OLD.embedding_space_id IS NOT NULL
                AND NEW.embedding_space_id IS DISTINCT FROM OLD.embedding_space_id)
           OR (OLD.status NOT IN ('receiving', 'spooled')
                AND NEW.data_class IS DISTINCT FROM OLD.data_class)
           OR (OLD.dispatched_at IS NOT NULL
                AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at)
           OR (OLD.first_byte_sent_at IS NOT NULL
                AND NEW.first_byte_sent_at IS DISTINCT FROM OLD.first_byte_sent_at)
           OR (OLD.occupancy_released_at IS NOT NULL
                AND NEW.occupancy_released_at IS DISTINCT FROM OLD.occupancy_released_at) THEN
            RAISE EXCEPTION 'a recorded reservation, resolution or stamp never changes' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = OLD.status THEN
            RETURN NEW;
        END IF;
        IF NOT (
            (OLD.status = 'receiving' AND NEW.status IN ('spooled', 'abandoned'))
            OR (OLD.status = 'spooled' AND NEW.status IN ('pending', 'abandoned'))
            OR (OLD.status = 'pending'
                AND NEW.status IN ('dispatching', 'released', 'abandoned'))
            OR (OLD.status = 'dispatching'
                AND NEW.status IN ('ok', 'failed', 'charged_uncertain'))
            OR (OLD.status = 'dispatching' AND NEW.status = 'released'
                AND NEW.first_byte_sent_at IS NULL)
        ) THEN
            RAISE EXCEPTION 'execution transition outside the D-24 table' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END $$
    """

INITIAL_SQL = """
    CREATE OR REPLACE FUNCTION ai_execution_transition() RETURNS trigger
    LANGUAGE plpgsql AS $$
    BEGIN
        IF TG_OP = 'INSERT' THEN
            IF NOT ((NEW.capability = 'ocr' AND NEW.status = 'receiving')
                    OR (NEW.capability <> 'ocr' AND NEW.status = 'pending')) THEN
                RAISE EXCEPTION 'an execution starts receiving (ocr) or pending' USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.capability IS DISTINCT FROM OLD.capability
           OR NEW.profile_key IS DISTINCT FROM OLD.profile_key
           OR NEW.client_scope_id IS DISTINCT FROM OLD.client_scope_id
           OR NEW.user_scope_id IS DISTINCT FROM OLD.user_scope_id
           OR NEW.tenant_scope_id IS DISTINCT FROM OLD.tenant_scope_id
           OR NEW.jti IS DISTINCT FROM OLD.jti
           OR NEW.issuer IS DISTINCT FROM OLD.issuer
           OR NEW.azp IS DISTINCT FROM OLD.azp
           OR NEW.job_ref IS DISTINCT FROM OLD.job_ref
           OR NEW.attempt IS DISTINCT FROM OLD.attempt
           OR NEW.input_sha256 IS DISTINCT FROM OLD.input_sha256
           OR NEW.input_bytes IS DISTINCT FROM OLD.input_bytes
           OR NEW.ocr_options_hash IS DISTINCT FROM OLD.ocr_options_hash
           OR (OLD.status <> 'receiving'
               AND (NEW.ocr_options IS DISTINCT FROM OLD.ocr_options
                    OR NEW.expected_execution_identity
                       IS DISTINCT FROM OLD.expected_execution_identity))
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'an execution''s binding is immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF (OLD.reserved_units IS NOT NULL
                AND NEW.reserved_units IS DISTINCT FROM OLD.reserved_units)
           OR (OLD.reservation_day IS NOT NULL
                AND NEW.reservation_day IS DISTINCT FROM OLD.reservation_day)
           OR (OLD.resolved_provider_id IS NOT NULL
                AND NEW.resolved_provider_id IS DISTINCT FROM OLD.resolved_provider_id)
           OR (OLD.resolved_boundary IS NOT NULL
                AND NEW.resolved_boundary IS DISTINCT FROM OLD.resolved_boundary)
           OR (OLD.resolved_model_id IS NOT NULL
                AND NEW.resolved_model_id IS DISTINCT FROM OLD.resolved_model_id)
           OR (OLD.resolved_profile_revision IS NOT NULL
                AND NEW.resolved_profile_revision IS DISTINCT FROM OLD.resolved_profile_revision)
           OR (OLD.resolved_credential_version IS NOT NULL
                AND NEW.resolved_credential_version IS DISTINCT FROM OLD.resolved_credential_version)
           OR (OLD.dispatched_at IS NOT NULL
                AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at)
           OR (OLD.first_byte_sent_at IS NOT NULL
                AND NEW.first_byte_sent_at IS DISTINCT FROM OLD.first_byte_sent_at)
           OR (OLD.occupancy_released_at IS NOT NULL
                AND NEW.occupancy_released_at IS DISTINCT FROM OLD.occupancy_released_at) THEN
            RAISE EXCEPTION 'a recorded reservation, resolution or stamp never changes' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = OLD.status THEN
            RETURN NEW;
        END IF;
        IF NOT (
            (OLD.status = 'receiving' AND NEW.status IN ('spooled', 'abandoned'))
            OR (OLD.status = 'spooled' AND NEW.status IN ('pending', 'abandoned'))
            OR (OLD.status = 'pending'
                AND NEW.status IN ('dispatching', 'released', 'abandoned'))
            OR (OLD.status = 'dispatching'
                AND NEW.status IN ('ok', 'failed', 'charged_uncertain'))
            OR (OLD.status = 'dispatching' AND NEW.status = 'released'
                AND NEW.first_byte_sent_at IS NULL)
        ) THEN
            RAISE EXCEPTION 'execution transition outside the D-24 table' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END $$
    """


def upgrade() -> None:
    op.execute(FROZEN_RESOLUTION_SQL)


def downgrade() -> None:
    op.execute(INITIAL_SQL)
