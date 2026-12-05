"""
The configured credential store (R-10), built once in ``core/deps.py``.

* ``database`` + ``local`` — envelopes in ``ai_db``, data keys wrapped under
  the KEK file (the default);
* ``database`` + ``vault_transit`` — the same envelopes, data keys wrapped by
  a Vault transit key (the recommended hardened mode, ``T23``);
* ``vault`` — one Vault KV v2 path per credential version, no envelope and no
  KEK (``T24``, C-06's prepare → write → commit protocol).

Every Vault use shares one D-20 session (:class:`VaultAccess`).
"""

from __future__ import annotations

from sqlalchemy import Engine

from ai_gateway.core.config import Settings

from .database import DatabaseCredentialStore
from .fingerprints import FingerprintKeys
from .kek import KekProvider, LocalKekProvider
from .kv import VaultKvCredentialStore
from .store import CredentialStore
from .vault import VaultAccess, VaultAuthFiles, VaultKv, VaultTransitKekProvider


class UnsupportedBackendError(RuntimeError):
    """The configured backend has no store in this build."""


def _vault_access(settings: Settings) -> VaultAccess:
    assert settings.AI_VAULT_ADDR is not None  # nosec B101 - required at boot
    assert settings.AI_VAULT_AUTH_METHOD is not None  # nosec B101
    return VaultAccess(
        settings.AI_VAULT_ADDR,
        settings.AI_VAULT_AUTH_METHOD,
        auth_files=VaultAuthFiles(
            token=settings.AI_VAULT_TOKEN_FILE,
            role_id=settings.AI_VAULT_ROLE_ID_FILE,
            secret_id=settings.AI_VAULT_SECRET_ID_FILE,
        ),
        ca_file=settings.AI_VAULT_CA_FILE,
        timeout_seconds=settings.AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS,
    )


def _kek_provider(settings: Settings) -> KekProvider:
    if settings.AI_CREDENTIAL_KEK_PROVIDER == "vault_transit":
        return VaultTransitKekProvider(
            _vault_access(settings),
            mount=str(settings.AI_VAULT_TRANSIT_MOUNT),
            key=str(settings.AI_VAULT_TRANSIT_KEY),
        )
    if settings.kek is None:  # the settings refuse this at boot
        raise UnsupportedBackendError("the local KEK provider needs a KEK file")
    return LocalKekProvider(settings.kek, settings.previous_keks)


def _fingerprint_keys(settings: Settings) -> FingerprintKeys | None:
    fingerprint_key = settings.fingerprint_key
    if fingerprint_key is None:
        if not settings.is_scheduler:
            # the settings refuse this at boot; the scheduler never fingerprints
            raise UnsupportedBackendError("a credential store needs a fingerprint key")
        return None
    return FingerprintKeys(fingerprint_key, settings.previous_fingerprint_key)


def build_credential_store(settings: Settings, engine: Engine) -> CredentialStore:
    """The store ``settings`` select."""
    fingerprints = _fingerprint_keys(settings)
    if settings.AI_CREDENTIAL_STORAGE_BACKEND == "vault":
        return VaultKvCredentialStore(
            engine,
            VaultKv(_vault_access(settings), mount=str(settings.AI_VAULT_KV_MOUNT)),
            fingerprints,
            deployment_id=settings.deployment_id,
            path_prefix=str(settings.AI_VAULT_KV_PATH_PREFIX),
            resolve_timeout_seconds=settings.AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS,
        )
    return DatabaseCredentialStore(
        engine,
        _kek_provider(settings),
        fingerprints,
        resolve_timeout_seconds=settings.AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS,
    )


__all__ = ["UnsupportedBackendError", "build_credential_store"]
