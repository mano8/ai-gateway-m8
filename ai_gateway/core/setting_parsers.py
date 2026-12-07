"""
Parsers for the gateway's comma-separated settings (C-14).

Each raises :class:`ValueError` with a message that names the setting and
never echoes a secret; :class:`~ai_gateway.core.config.Settings` calls them
while it validates.
"""

from __future__ import annotations

from ai_sdk_m8.schemas import V1_CAPABILITIES, Capability


def split_list(raw: str) -> list[str]:
    """The non-empty, stripped items of a comma-separated setting."""
    return [item.strip() for item in raw.split(",") if item.strip()]


def parse_capabilities(raw: str | None) -> frozenset[Capability]:
    """``AI_CAPABILITIES_ENABLED``: distinct V1 capabilities; none when unset."""
    if raw is None:
        return frozenset()
    names = split_list(raw)
    try:
        capabilities = [Capability(name) for name in names]
    except ValueError:
        raise ValueError(
            "AI_CAPABILITIES_ENABLED names an unknown capability"
        ) from None
    if len(set(capabilities)) != len(capabilities):
        raise ValueError("AI_CAPABILITIES_ENABLED repeats a capability")
    if not set(capabilities) <= V1_CAPABILITIES:
        raise ValueError("AI_CAPABILITIES_ENABLED names a capability with no V1 route")
    return frozenset(capabilities)


def valid_port(text: str) -> int:
    """A TCP port, 1–65535, written in decimal digits only."""
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError(f"{text!r} is not a TCP port")
    return int(text)


def _label_ok(label: str) -> bool:
    return (
        0 < len(label) <= 63
        and label[0].isalnum()
        and label[-1].isalnum()
        and all(c.isalnum() or c == "-" for c in label)
        and label.isascii()
        and label == label.lower()
    )


def _hostname_ok(name: str) -> bool:
    labels = name.split(".")
    return all(_label_ok(label) for label in labels) and not all(
        label.isdigit() for label in labels
    )


def parse_internal_hosts(raw: str | None) -> frozenset[tuple[str, int]]:
    """``AI_PROVIDER_ALLOWED_INTERNAL_HOSTS``: lower-case ``name:port`` pairs."""
    if raw is None:
        return frozenset()
    hosts: set[tuple[str, int]] = set()
    for entry in split_list(raw):
        name, sep, port = entry.rpartition(":")
        if not sep or not _hostname_ok(name):
            raise ValueError(
                f"AI_PROVIDER_ALLOWED_INTERNAL_HOSTS entry {entry!r} is not a "
                "lower-case name:port pair"
            )
        hosts.add((name, valid_port(port)))
    return frozenset(hosts)


#: The ``AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS`` value that names no external host.
NO_EXTERNAL_HOST = "none"


def parse_external_hosts(raw: str | None) -> frozenset[str] | None:
    """
    ``AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS``: lower-case public host names (T34e).

    Unset is ``None``: no host restriction, which the settings refuse under
    production or strict mode. ``none`` alone is the empty list, so no
    external destination at all. Each entry is a literal name of two labels or
    more, in its ASCII (IDNA) form; an address, a port, a wildcard or a single
    label is refused.
    """
    if raw is None:
        return None
    entries = split_list(raw)
    if entries == [NO_EXTERNAL_HOST]:
        return frozenset()
    if not entries:
        raise ValueError(
            "AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS lists no host; "
            f"set it to {NO_EXTERNAL_HOST!r} to allow no external provider"
        )
    for entry in entries:
        if "." not in entry or not _hostname_ok(entry):
            raise ValueError(
                f"AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS entry {entry!r} is not a "
                "lower-case host name of two labels or more (no address, port "
                "or wildcard)"
            )
    return frozenset(entries)


__all__ = [
    "NO_EXTERNAL_HOST",
    "parse_capabilities",
    "parse_external_hosts",
    "parse_internal_hosts",
    "split_list",
    "valid_port",
]
