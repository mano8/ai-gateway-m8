"""
Bounded reading of a provider's answer (D-20): size, encoding and JSON shape.

:class:`BoundedBody` counts the bytes as they arrive — before and after
``gzip``/``deflate`` inflation — and refuses past the response bound;
:func:`parse_json` refuses non-UTF-8 text, the non-standard constants and a
nesting deeper than :data:`MAX_RESPONSE_JSON_DEPTH`. Every refusal is a typed
:class:`~ai_gateway.providers.errors.ProviderFailure`; nothing here logs the
body. :mod:`ai_gateway.providers.http` re-exports the public names.
"""

from __future__ import annotations

import json
import zlib
from typing import Final

from ai_sdk_m8.schemas import AiErrorCode
from ai_sdk_m8.schemas.errors import ProviderStatusClass
from pydantic import JsonValue

from .errors import ProviderFailure

#: Nesting depth beyond which a provider's JSON answer is refused. C-14
#: names no setting: a capability answer is at most a few levels deep.
MAX_RESPONSE_JSON_DEPTH: Final = 32


def _rejected() -> ProviderFailure:
    return ProviderFailure(
        AiErrorCode.PROVIDER_REJECTED, status_class=ProviderStatusClass.SUCCESS
    )


def _too_large() -> ProviderFailure:
    return ProviderFailure(
        AiErrorCode.RESPONSE_TOO_LARGE, status_class=ProviderStatusClass.SUCCESS
    )


def _refuse_constant(_name: str) -> None:
    raise ValueError("NaN and Infinity are not JSON")


def json_depth(value: JsonValue) -> int:
    """The nesting depth of a parsed JSON value (a scalar is 0)."""
    deepest = 0
    stack: list[tuple[JsonValue, int]] = [(value, 1)]
    while stack:
        node, level = stack.pop()
        if isinstance(node, dict):
            children = list(node.values())
        elif isinstance(node, list):
            children = node
        else:
            continue
        deepest = max(deepest, level)
        stack.extend((child, level + 1) for child in children)
    return deepest


def parse_json(body: bytes, *, max_depth: int = MAX_RESPONSE_JSON_DEPTH) -> JsonValue:
    """Strict UTF-8 JSON, ``NaN``/``Infinity`` refused, at most ``max_depth`` deep."""
    if not body:
        return None
    try:
        value: JsonValue = json.loads(
            body.decode("utf-8"), parse_constant=_refuse_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _rejected() from None
    if json_depth(value) > max_depth:
        raise _rejected()
    return value


def _inflater(content_encoding: str | None) -> zlib._Decompress | None:
    codings = [c.strip() for c in (content_encoding or "").lower().split(",")]
    codings = [c for c in codings if c]
    if codings in ([], ["identity"]):
        return None
    if codings in (["gzip"], ["x-gzip"]):
        return zlib.decompressobj(zlib.MAX_WBITS | 16)
    if codings == ["deflate"]:
        return zlib.decompressobj(zlib.MAX_WBITS)
    raise _rejected()


class BoundedBody:
    """
    One answer's body, counted on the wire **and** after decoding.

    A compressed answer is inflated in steps that never produce more than
    the bytes still allowed, so a decompression bomb stops at the cap
    instead of being expanded first.
    """

    def __init__(self, content_encoding: str | None, limit: int) -> None:
        self._limit = limit
        self._raw = 0
        self._decoded = bytearray()
        self._inflater = _inflater(content_encoding)

    def feed(self, chunk: bytes) -> None:
        """Add one raw chunk; refuse once either count passes the cap."""
        self._raw += len(chunk)
        if self._raw > self._limit:
            raise _too_large()
        if self._inflater is None:
            self._append(chunk)
            return
        room = self._limit - len(self._decoded) + 1
        try:
            inflated = self._inflater.decompress(chunk, room)
        except zlib.error:
            raise _rejected() from None
        if self._inflater.unconsumed_tail:
            raise _too_large()
        self._append(inflated)

    def _append(self, data: bytes) -> None:
        if len(self._decoded) + len(data) > self._limit:
            raise _too_large()
        self._decoded += data

    def finish(self) -> bytes:
        """The decoded body; a truncated or trailing-garbage stream is refused."""
        if self._inflater is not None and (
            not self._inflater.eof or self._inflater.unused_data
        ):
            raise _rejected()
        return bytes(self._decoded)


__all__ = ["MAX_RESPONSE_JSON_DEPTH", "BoundedBody", "json_depth", "parse_json"]
