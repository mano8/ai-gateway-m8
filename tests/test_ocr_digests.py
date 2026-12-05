"""
The gateway's OCR digests are the SDK's C-01 definitions (``T14a``).

media-service recomputes ``ocr_options_hash`` and the media worker checks a
receipt's ``result_sha256``, so the gateway must not carry its own copy: both
names are the ``ai-sdk-m8`` functions, pinned here to the known-answer
vectors the installed package ships.
"""

from __future__ import annotations

from typing import Any

import pytest
from ai_sdk_m8.schemas import (
    OCR_RESULT_MAX_DEPTH,
    OcrOptions,
    OcrResult,
    ocr_options_hash,
    ocr_result_sha256,
)
from ai_sdk_m8.testing import load_ocr_digest_vectors

from ai_gateway.execution import ocr, receipts
from ai_gateway.providers.http import MAX_RESPONSE_JSON_DEPTH

VECTORS: dict[str, Any] = load_ocr_digest_vectors()


def test_the_gateway_uses_the_sdk_functions() -> None:
    assert ocr.options_hash is ocr_options_hash
    probe = OcrResult.model_validate(VECTORS["ocr_result_sha256"][0]["result"])
    assert receipts.result_sha256(probe) == ocr_result_sha256(probe)


def test_the_result_depth_bound_is_the_response_depth_cap() -> None:
    assert OCR_RESULT_MAX_DEPTH == MAX_RESPONSE_JSON_DEPTH


@pytest.mark.parametrize("case", VECTORS["ocr_options_hash"], ids=lambda c: c["name"])
def test_options_hash_known_answer(case: dict[str, Any]) -> None:
    assert (
        ocr.options_hash(OcrOptions.model_validate(case["options"])) == case["sha256"]
    )


@pytest.mark.parametrize("case", VECTORS["ocr_result_sha256"], ids=lambda c: c["name"])
def test_result_sha256_known_answer(case: dict[str, Any]) -> None:
    result = OcrResult.model_validate(case["result"])
    assert receipts.jcs(result.model_dump(mode="json")).decode() == case["jcs"]
    assert receipts.result_sha256(result) == case["sha256"]


def test_the_plan_s_required_options_are_covered() -> None:
    by_name = {c["name"]: c for c in VECTORS["ocr_options_hash"]}
    assert OcrOptions.model_validate(by_name["no_pages"]["options"]) == OcrOptions()
    assert OcrOptions.model_validate(by_name["pages_0_2"]["options"]) == OcrOptions(
        pages=(0, 2)
    )
