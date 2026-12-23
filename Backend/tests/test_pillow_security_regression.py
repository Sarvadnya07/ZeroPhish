"""Regression tests confirming CVE-2026-137940 (Pillow TIFF/ImageMath) stays unreachable."""
from __future__ import annotations

import base64
from pathlib import Path

import pytest

from vision.security import (
    ImageSecurityError,
    ImageSecurityValidator,
    UnsupportedImageFormatError,
)


@pytest.mark.parametrize(
    "header",
    [
        b"II*\x00\x08\x00\x00\x00" + b"\x00" * 64,  # Little-endian TIFF
        b"MM\x00*\x00\x00\x00\x08" + b"\x00" * 64,  # Big-endian TIFF
    ],
)
def test_tiff_payload_rejected_before_pillow_decode(header: bytes):
    b64 = base64.b64encode(header).decode("ascii")
    with pytest.raises(UnsupportedImageFormatError):
        ImageSecurityValidator.validate_and_extract(b64)


@pytest.mark.parametrize(
    "bad_payload",
    [
        "",
        "not-valid-base64!!!",
        base64.b64encode(b"tiny").decode("ascii"),
    ],
)
def test_malformed_or_undersized_payload_rejected(bad_payload: str):
    with pytest.raises(ImageSecurityError):
        ImageSecurityValidator.validate_and_extract(bad_payload)


def test_vision_security_module_never_uses_imagemath():
    src = Path(__file__).resolve().parents[1] / "vision" / "security.py"
    text = src.read_text(encoding="utf-8")
    assert "ImageMath" not in text
    assert "Image.eval" not in text
