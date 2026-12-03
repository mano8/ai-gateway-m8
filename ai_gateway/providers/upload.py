"""
The ``multipart/form-data`` framing of one provider upload (D-20).

Every field name, value, file name and media type is checked against a
closed token set before it reaches a part header, and the file part streams
from its source with its verified size enforced: a source that ends early,
runs long or fails mid-body stops the upload with a typed failure.
:mod:`ai_gateway.providers.http` sends it and re-exports the public names.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from typing import Final

from ai_sdk_m8.schemas import AiErrorCode

from .errors import ProviderFailure, refused_before_send

# A multipart field name, value, file name or media type the gateway sets:
# no quote, backslash, CR or LF can reach the part headers.
_FORM_TOKEN: Final = re.compile(r"[A-Za-z0-9._/+-]{1,200}")


@dataclass(frozen=True)
class Upload:
    """One file part and its form fields, for a ``multipart/form-data`` upload."""

    fields: Mapping[str, str]
    field_name: str
    file_name: str
    media_type: str
    size: int
    chunks: Callable[[], AsyncIterator[bytes]]


def _token(value: str) -> str:
    if not _FORM_TOKEN.fullmatch(value):
        raise refused_before_send(AiErrorCode.PROVIDER_REJECTED)
    return value


def multipart_frame(upload: Upload, boundary: str) -> tuple[bytes, bytes]:
    """The bytes before and after the file content; every token is checked."""
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{_token(name)}"'
        f"\r\n\r\n{_token(value)}\r\n"
        for name, value in upload.fields.items()
    ]
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; "
        f'name="{_token(upload.field_name)}"; filename="{_token(upload.file_name)}"'
        f"\r\nContent-Type: {_token(upload.media_type)}\r\n\r\n"
    )
    return "".join(parts).encode("ascii"), f"\r\n--{boundary}--\r\n".encode("ascii")


async def multipart_body(
    head: bytes, upload: Upload, tail: bytes
) -> AsyncIterator[bytes]:
    """The upload body: ``head``, the file's bytes at their verified size, ``tail``."""
    yield head
    sent = 0
    try:
        async for chunk in upload.chunks():
            sent += len(chunk)
            if sent > upload.size:
                break
            yield chunk
    except Exception:  # noqa: BLE001 - a source that fails mid-body is typed here
        raise ProviderFailure(AiErrorCode.PROVIDER_UNREACHABLE) from None
    if sent != upload.size:
        # The source changed under the upload: stop rather than send a body
        # whose length or content differs from what was verified.
        raise ProviderFailure(AiErrorCode.PROVIDER_UNREACHABLE)
    yield tail


__all__ = ["Upload", "multipart_body", "multipart_frame"]
