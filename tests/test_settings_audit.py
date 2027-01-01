"""auth-sdk-m8's settings audit over the gateway's class (settings ``SV10``).

The vector and environment audits pass. The rest is a ratchet: every other
finding must be one of the known gaps below, so a new one fails the suite,
and a gap that closes must leave the list.

* ``classification``: the gateway's own fields declare no validation class.
  The markers (``secret_transport``, ``number``, ``url``, ...) live in
  ``auth_sdk_m8.core.setting_classes``, which service code may not import
  (``TID251``); fastapi-m8 does not re-export them yet.
* ``secret-lists``: ``AI_SERVICE_CLIENTS`` is in ``secret_fields`` (it holds
  the client digests) but has no secret class until it is classified.
* ``redaction``: ``DB_PASSWORD`` appears in the dump through auth-sdk-m8's
  ``SQLALCHEMY_DATABASE_URI`` computed field, inherited, not the gateway's.
"""

from __future__ import annotations

from auth_sdk_m8.testing.settings_audit import (
    audit_environment,
    audit_settings,
    audit_vectors,
)
from ai_gateway.core.config import Settings

BASE: dict[str, object] = {"_env_file": None}

#: The fields the gateway declares or redeclares (``SERVICE_VERSION`` and the
#: ``CONTRACT_*`` defaults included).
OWN_FIELDS = frozenset(Settings.__annotations__) & frozenset(Settings.model_fields)

KNOWN_GAPS = frozenset(
    {("classification", name) for name in OWN_FIELDS}
    | {("secret-lists", "secret_fields"), ("redaction", "DB_PASSWORD")}
)


def test_the_vector_and_environment_audits_pass() -> None:
    assert [str(f) for f in audit_vectors(Settings, BASE)] == []
    assert [str(f) for f in audit_environment(Settings, BASE)] == []


def test_the_audit_reports_only_the_known_gaps() -> None:
    found = {(f.check, f.field) for f in audit_settings(Settings, BASE)}
    assert found - KNOWN_GAPS == set()
    # Every own field is still unclassified: drop a name once it is classified.
    assert {name for check, name in found if check == "classification"} == OWN_FIELDS


def test_no_field_uses_a_reserved_prefix() -> None:
    for name in Settings.model_fields:
        assert not name.startswith(Settings.RESERVED_ENV_PREFIXES), name
