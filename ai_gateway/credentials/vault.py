"""
The Vault client (D-20) and the ``vault_transit`` KEK provider (D-23, T23).

**Client.** ``hvac`` runs on a dedicated ``requests.Session`` with
``trust_env = False`` — no proxy variables, no ``.netrc`` — TLS verification
always on (``AI_VAULT_CA_FILE`` or the system store, never off) and
redirects refused: ``requests`` strips ``Authorization`` on a cross-host
redirect but not ``X-Vault-Token``, so ``AI_VAULT_ADDR`` names the active node
or its load balancer and nothing else is ever contacted. Every call is
bounded by ``AI_CREDENTIAL_RESOLVE_TIMEOUT_SECONDS``.

**Authentication.** ``token_file`` reads the token from its file (a Vault
Agent may rewrite it); ``approle`` logs in with the role and secret ids read
from their files, and logs in again before the token's lease runs out. A
``403`` re-authenticates once and retries. Neither the token nor the
``secret_id`` is ever logged or put in an exception.

**Transit.** A data key is wrapped by ``transit/encrypt`` and unwrapped by
``transit/decrypt``, both with the version's AAD as ``associated_data``, so
a wrapped key moved to another row never unwraps. The generation label is
``transit-v<n>``, learnt from the encrypt answers. ``rewrap`` decrypts and
encrypts again: Vault's ``transit/rewrap`` takes no associated data. Health
uses only what execution needs — ``auth/token/lookup-self`` and an encrypt →
decrypt round trip of a constant — never a read of the key's metadata, which
the documented policy does not grant. Vault being unreachable is a
:class:`~ai_gateway.credentials.kek.KekError` (``credential_unavailable``),
never a fallback.

**KV v2** (:class:`VaultKv`, the ``vault`` storage backend, ``T24``): one
create-only (``cas = 0``) write per path, reads of its only version,
``metadata`` deletes confirmed by a read that finds no path, listings of the
installation's namespace, and the mount ``config`` read that refuses a set
``delete_version_after``.
"""

from __future__ import annotations

import base64
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, TypeVar

import hvac
import requests
from hvac import exceptions as hvac_exceptions

from ai_gateway.core.keyfiles import KeyFileError, load_secret_text

from .kek import KekError, WrappedKey

T = TypeVar("T")

#: Prefix of every transit generation label.
TRANSIT_PREFIX: Final = "transit-v"

#: Fraction of an AppRole lease after which the gateway logs in again.
RELOGIN_AT: Final = 0.8

#: The non-secret probe ``health`` round-trips.
_PROBE: Final = b"m8.ai.transit-probe.v1"


def vault_session(ca_file: Path | None) -> requests.Session:
    """A session that ignores the environment and verifies TLS (D-20)."""
    session = requests.Session()
    session.trust_env = False
    session.verify = str(ca_file) if ca_file is not None else True
    session.max_redirects = 0
    return session


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True)
class VaultAuthFiles:
    """The secret files one auth method reads: a token, or an AppRole pair."""

    token: Path | None = None
    role_id: Path | None = None
    secret_id: Path | None = None


_NO_AUTH_FILES: Final = VaultAuthFiles()


class VaultAccess:
    """An authenticated ``hvac`` client, renewed as its token requires."""

    def __init__(
        self,
        addr: str,
        auth_method: str,
        *,
        auth_files: VaultAuthFiles = _NO_AUTH_FILES,
        ca_file: Path | None = None,
        timeout_seconds: float = 5.0,
        session_factory: Callable[[Path | None], requests.Session] = vault_session,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._addr = addr
        self._auth_method = auth_method
        self._files = {
            "token": auth_files.token,
            "role": auth_files.role_id,
            "secret": auth_files.secret_id,
        }
        self._ca_file = ca_file
        self._timeout = timeout_seconds
        self._session_factory = session_factory
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._client: hvac.Client | None = None
        self._renew_after: float | None = None

    def __repr__(self) -> str:
        return f"VaultAccess(addr={self._addr!r}, auth_method={self._auth_method!r})"

    def _read(self, name: str) -> str:
        path = self._files[name]
        if path is None:
            raise KekError("a Vault authentication file is not configured")
        try:
            return load_secret_text(path, what=f"the Vault {name} file")
        except KeyFileError:
            raise KekError("a Vault authentication file is not readable") from None

    def _new_client(self, token: str | None = None) -> hvac.Client:
        verify: bool | str = str(self._ca_file) if self._ca_file is not None else True
        return hvac.Client(
            url=self._addr,
            token=token,
            verify=verify,
            timeout=self._timeout,
            allow_redirects=False,
            session=self._session_factory(self._ca_file),
        )

    def _login(self) -> hvac.Client:
        if self._auth_method == "token_file":
            self._renew_after = None
            return self._new_client(self._read("token"))
        client = self._new_client()
        answer = client.auth.approle.login(
            role_id=self._read("role"), secret_id=self._read("secret")
        )
        # hvac raises unless the login answered JSON (it reads the token from
        # it), so ``answer`` is the parsed body here.
        auth = answer.get("auth") if isinstance(answer, dict) else None
        lease = int((auth or {}).get("lease_duration") or 0)
        self._renew_after = self._monotonic() + lease * RELOGIN_AT if lease else None
        return client

    def _current(self, *, fresh: bool) -> hvac.Client:
        with self._lock:
            expired = (
                self._renew_after is not None and self._monotonic() >= self._renew_after
            )
            if fresh or expired or self._client is None:
                self._client = self._login()
            return self._client

    def call(self, operation: Callable[[hvac.Client], T]) -> T:
        """Run ``operation``; log in again once on a ``403``; never a fallback."""
        try:
            try:
                return operation(self._current(fresh=False))
            except hvac_exceptions.Forbidden:
                return operation(self._current(fresh=True))
        except KekError:
            raise
        except (
            hvac_exceptions.VaultError,
            requests.RequestException,
            ValueError,
            KeyError,
            TypeError,
        ):
            raise KekError("the Vault call failed") from None


def _data(answer: object) -> dict[str, Any]:
    """The ``data`` of a 200 answer; anything else (a 3xx, …) is a failure."""
    if not isinstance(answer, dict) or not isinstance(answer.get("data"), dict):
        raise KekError("Vault gave no usable answer")
    data: dict[str, Any] = answer["data"]
    return data


class VaultTransitKekProvider:
    """Data keys wrapped by a Vault transit key."""

    provider = "vault_transit"

    def __init__(self, access: VaultAccess, *, mount: str, key: str) -> None:
        self._access = access
        self._mount = mount
        self.key_id = key
        self._active: str | None = None

    def __repr__(self) -> str:
        return f"VaultTransitKekProvider(key={self.key_id!r}, access={self._access!r})"

    @property
    def active_version(self) -> str:
        """The generation the last encrypt used (probed when unknown)."""
        if self._active is None:
            self.probe()
        assert self._active is not None  # nosec B101 - set by a successful probe
        return self._active

    def covers(self, version: str) -> bool:
        """Every transit generation; Vault holds them until a verified rewrap."""
        return version.startswith(TRANSIT_PREFIX)

    def wrap(self, dek: bytes, aad: bytes) -> WrappedKey:
        """``transit/encrypt`` with the AAD as associated data."""
        data = _data(
            self._access.call(
                lambda client: client.secrets.transit.encrypt_data(
                    name=self.key_id,
                    plaintext=_b64(dek),
                    associated_data=_b64(aad),
                    mount_point=self._mount,
                )
            )
        )
        ciphertext = str(data["ciphertext"])
        self._active = f"{TRANSIT_PREFIX}{int(data['key_version'])}"
        return WrappedKey(ciphertext.encode("ascii"), None, self.key_id, self._active)

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        """``transit/decrypt`` with the AAD as associated data."""
        if not self.covers(wrapped.key_version) or wrapped.key_id != self.key_id:
            raise KekError("the KEK generation this row needs is not configured")
        data = _data(
            self._access.call(
                lambda client: client.secrets.transit.decrypt_data(
                    name=self.key_id,
                    ciphertext=wrapped.wrapped_dek.decode("ascii"),
                    associated_data=_b64(aad),
                    mount_point=self._mount,
                )
            )
        )
        return base64.b64decode(str(data["plaintext"]), validate=True)

    def rewrap(self, wrapped: WrappedKey, aad: bytes) -> WrappedKey:
        """Decrypt, then encrypt under the latest transit version."""
        dek = bytearray(self.unwrap(wrapped, aad))
        try:
            return self.wrap(bytes(dek), aad)
        finally:
            dek[:] = bytes(len(dek))

    def probe(self) -> None:
        """``lookup-self`` and an encrypt → decrypt round trip of a constant."""
        self._access.call(lambda client: _data(client.auth.token.lookup_self()))
        self.unwrap(self.wrap(_PROBE, _PROBE), _PROBE)


# --- KV v2 (the ``vault`` storage backend, T24) -------------------------------------

#: The mount ``config`` values that mean "versions are never deleted by age".
_NO_AUTO_DELETE: Final = frozenset({None, 0, "0", "0s", ""})


class VaultKv:
    """
    The KV v2 operations the ``vault`` backend uses, on one mount.

    Every path is written **once** with ``cas = 0`` (create-only), read at its
    only version, and destroyed by a ``metadata`` delete (every version and the
    metadata, D-43). A ``404`` is an absent path, never an error; anything else
    that fails is a :class:`~ai_gateway.credentials.kek.KekError`.
    """

    def __init__(self, access: VaultAccess, *, mount: str) -> None:
        self._access = access
        self.mount = mount

    def __repr__(self) -> str:
        return f"VaultKv(mount={self.mount!r}, access={self._access!r})"

    def create(self, path: str, data: dict[str, Any]) -> bool:
        """Write ``path`` only if it has no version; ``False`` when it already has."""

        def operation(client: hvac.Client) -> bool:
            try:
                client.secrets.kv.v2.create_or_update_secret(
                    path=path, secret=data, cas=0, mount_point=self.mount
                )
            except hvac_exceptions.InvalidRequest:
                return False  # the check-and-set refused: some version exists
            return True

        return self._access.call(operation)

    def read(self, path: str) -> dict[str, Any] | None:
        """The data of ``path``'s current version; ``None`` when there is none."""

        def operation(client: hvac.Client) -> dict[str, Any] | None:
            try:
                answer = client.secrets.kv.v2.read_secret_version(
                    path=path, mount_point=self.mount, raise_on_deleted_version=True
                )
            except hvac_exceptions.InvalidPath:
                return None
            data = _data(answer).get("data")
            if not isinstance(data, dict):
                raise KekError("Vault gave no usable answer")
            return data

        return self._access.call(operation)

    def exists(self, path: str) -> bool:
        """Whether ``path`` has metadata (any version, deleted or not)."""

        def operation(client: hvac.Client) -> bool:
            try:
                _data(
                    client.secrets.kv.v2.read_secret_metadata(
                        path=path, mount_point=self.mount
                    )
                )
            except hvac_exceptions.InvalidPath:
                return False
            return True

        return self._access.call(operation)

    def destroy(self, path: str) -> bool:
        """``metadata`` delete of ``path``; ``True`` once a read finds no path."""
        self._access.call(
            lambda client: client.secrets.kv.v2.delete_metadata_and_all_versions(
                path=path, mount_point=self.mount
            )
        )
        return not self.exists(path)

    def list(self, path: str) -> list[str]:
        """The keys directly under ``path`` (folders end in ``/``); ``[]`` if none."""

        def operation(client: hvac.Client) -> list[str]:
            try:
                answer = client.secrets.kv.v2.list_secrets(
                    path=path, mount_point=self.mount
                )
            except hvac_exceptions.InvalidPath:
                return []
            keys = _data(answer).get("keys")
            if not isinstance(keys, list):
                raise KekError("Vault gave no usable answer")
            return [str(key) for key in keys]

        return self._access.call(operation)

    def check_mount(self) -> None:
        """
        Refuse a mount whose ``config`` deletes versions by age.

        ``delete_version_after`` would delete a version Vault-side regardless of
        the artifact rows that still need it (D-43), so a set value refuses
        boot and fails health. Reading the ``config`` is a granted read.
        """
        config = _data(
            self._access.call(
                lambda client: client.secrets.kv.v2.read_configuration(
                    mount_point=self.mount
                )
            )
        )
        if config.get("delete_version_after") not in _NO_AUTO_DELETE:
            raise KekError(
                f"the KV mount {self.mount!r} sets delete_version_after; "
                "versions must never be deleted by age (D-43)"
            )

    def probe(self) -> None:
        """``lookup-self`` and the mount check: what every KV use needs."""
        self._access.call(lambda client: _data(client.auth.token.lookup_self()))
        self.check_mount()


__all__ = [
    "RELOGIN_AT",
    "TRANSIT_PREFIX",
    "VaultAccess",
    "VaultAuthFiles",
    "VaultKv",
    "VaultTransitKekProvider",
    "vault_session",
]
