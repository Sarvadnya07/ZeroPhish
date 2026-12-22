"""Regression tests for DEF-01, DEF-02, and DEF-03 from tier_audit."""
from __future__ import annotations

import math
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from fusion.engine import (
    calculate_fused_score,
    calculate_partial_score,
    determine_canonical_verdict,
)
from tier_2.ml_model import PhishingMLModel
from tier_3.base import ProviderCapabilities, ProviderExecutionStatus, ProviderRawResponse
from tier_3.router import Tier3Router
from tier_3.validator import validate_and_normalize_response


# ---------- DEF-01: Non-finite & invalid numeric score guards ----------
@pytest.mark.parametrize(
    "score,is_degraded,det_eval,expected",
    [
        (0, False, True, "SAFE"),
        (0.1, False, True, "SAFE"),
        (29.99, False, True, "SAFE"),
        (30, False, True, "SUSPICIOUS"),
        (69.99, False, True, "SUSPICIOUS"),
        (70, False, True, "CRITICAL"),
        (99.99, False, True, "CRITICAL"),
        (100, False, True, "CRITICAL"),
        (-1, False, True, "SAFE"),
        (101, False, True, "CRITICAL"),
        (None, False, True, "UNKNOWN"),
        (float("nan"), False, True, "UNKNOWN"),
        (float("inf"), False, True, "UNKNOWN"),
        (float("-inf"), False, True, "UNKNOWN"),
        (True, False, True, "UNKNOWN"),
        (False, False, True, "UNKNOWN"),
        ("not-a-number", False, True, "UNKNOWN"),
        ("nan", False, True, "UNKNOWN"),
        ("inf", False, True, "UNKNOWN"),
        (10.0, False, False, "UNKNOWN"),
        (10.0, True, True, "SUSPICIOUS"),
    ],
)
def test_def01_determine_canonical_verdict_numeric_safety(score, is_degraded, det_eval, expected):
    assert determine_canonical_verdict(score, is_degraded=is_degraded, deterministic_evaluated=det_eval) == expected


def test_def01_partial_and_fused_exclude_non_finite_and_bool():
    assert calculate_partial_score(float("nan"), 40.0) == 40.0
    assert calculate_partial_score(float("inf"), float("-inf")) is None
    assert calculate_partial_score(True, False) is None
    fs, weights = calculate_fused_score(tier1_score=20.0, tier2_score=float("nan"), tier3_score=float("inf"))
    assert fs == 20.0
    assert weights == {"tier1": 1.0}
    assert math.isfinite(fs)


# ---------- DEF-02: Offline-by-default DistilBERT model loading ----------
@pytest.mark.asyncio
async def test_def02_phishing_ml_model_never_downloads_without_opt_in(monkeypatch):
    monkeypatch.delenv("HF_MODEL_ALLOW_DOWNLOAD", raising=False)
    calls = []

    def _fail_local(*args, **kwargs):
        calls.append(kwargs.get("local_files_only"))
        if kwargs.get("local_files_only"):
            raise OSError("Local cache miss")
        raise AssertionError("Unexpected outbound HuggingFace download attempted!")

    mock_tok = MagicMock(from_pretrained=MagicMock(side_effect=_fail_local))
    mock_mdl = MagicMock(from_pretrained=MagicMock(side_effect=_fail_local))

    with patch("tier_2.ml_model.AutoTokenizer", mock_tok), patch("tier_2.ml_model.AutoModelForSequenceClassification", mock_mdl):
        model = PhishingMLModel(model_name="nonexistent/offline-check", cache_dir=tempfile.gettempdir())
        loaded = await model.load_model()

    assert loaded is False
    assert model._health["status"] == "error"
    assert calls == [True]


@pytest.mark.asyncio
async def test_def02_phishing_ml_model_loads_from_cache_offline(monkeypatch):
    monkeypatch.delenv("HF_MODEL_ALLOW_DOWNLOAD", raising=False)
    calls = []

    def _ok_local(*args, **kwargs):
        calls.append(kwargs.get("local_files_only"))
        if kwargs.get("local_files_only"):
            return MagicMock()
        raise AssertionError("Unexpected outbound download when cache is present!")

    mock_tok = MagicMock(from_pretrained=MagicMock(side_effect=_ok_local))
    mock_mdl = MagicMock(from_pretrained=MagicMock(side_effect=_ok_local))

    with patch("tier_2.ml_model.AutoTokenizer", mock_tok), patch("tier_2.ml_model.AutoModelForSequenceClassification", mock_mdl):
        model = PhishingMLModel(model_name="cached/offline-check", cache_dir=tempfile.gettempdir())
        loaded = await model.load_model()

    assert loaded is True
    assert model._health["status"] == "healthy"
    assert calls == [True, True]


@pytest.mark.asyncio
async def test_def02_phishing_ml_model_explicit_opt_in_download(monkeypatch):
    monkeypatch.setenv("HF_MODEL_ALLOW_DOWNLOAD", "true")
    tok_calls = []

    def _miss_then_ok(*args, **kwargs):
        tok_calls.append(kwargs.get("local_files_only", False))
        if kwargs.get("local_files_only"):
            raise OSError("Local cache miss")
        return MagicMock()

    mock_tok = MagicMock(from_pretrained=MagicMock(side_effect=_miss_then_ok))
    mock_mdl = MagicMock(from_pretrained=MagicMock(return_value=MagicMock()))

    with patch("tier_2.ml_model.AutoTokenizer", mock_tok), patch("tier_2.ml_model.AutoModelForSequenceClassification", mock_mdl):
        model = PhishingMLModel(model_name="optin/download-check", cache_dir=tempfile.gettempdir())
        loaded = await model.load_model()

    assert loaded is True
    assert tok_calls == [True, False]


def test_def02_provision_script_verifies_sha256_and_missing_files(tmp_path):
    import hashlib
    import json
    from scripts.provision_tier2_model import _repo_cache_dir, provision_model

    model_id = "synthetic/test-distilbert"
    revision = "0123456789abcdef0123456789abcdef01234567"
    repo_dir = _repo_cache_dir(tmp_path, model_id)
    snap_dir = repo_dir / "snapshots" / revision
    snap_dir.mkdir(parents=True)

    weights_bytes = b"synthetic-weights-bytes"
    expected_sha = hashlib.sha256(weights_bytes).hexdigest()

    (snap_dir / "config.json").write_text(json.dumps({"id2label": {"0": "safe", "1": "phishing"}}), encoding="utf-8")
    (snap_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
    (snap_dir / "tokenizer_config.json").write_text("{}", encoding="utf-8")
    (snap_dir / "model.safetensors").write_bytes(weights_bytes)

    # 1. Valid snapshot passes verification and writes refs/main
    res = provision_model(
        model_id=model_id,
        revision=revision,
        cache_dir=tmp_path,
        expected_sha256=expected_sha,
        skip_download=True,
        verify_load=False,
    )
    assert res["status"] == "ok"
    assert res["downloaded"] is False
    assert res["sha256_verified"] is True
    assert (repo_dir / "refs" / "main").read_text(encoding="utf-8") == revision

    # 2. Tampered SHA-256 fails explicitly
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        provision_model(
            model_id=model_id,
            revision=revision,
            cache_dir=tmp_path,
            expected_sha256="0" * 64,
            skip_download=True,
            verify_load=False,
        )

    # 3. Missing snapshot with skip_download=True fails explicitly (no fabricated inference)
    with pytest.raises(FileNotFoundError):
        provision_model(
            model_id=model_id,
            revision="deadbeef" * 5,
            cache_dir=tmp_path,
            expected_sha256=expected_sha,
            skip_download=True,
            verify_load=False,
        )


def test_def02_provision_script_explicit_download_path(tmp_path):
    import hashlib
    import json
    from scripts.provision_tier2_model import _repo_cache_dir, provision_model

    model_id = "synthetic/dl-distilbert"
    revision = "abcdef0123456789abcdef0123456789abcdef01"
    snap_dir = _repo_cache_dir(tmp_path, model_id) / "snapshots" / revision
    weights_bytes = b"downloaded-weights"
    expected_sha = hashlib.sha256(weights_bytes).hexdigest()

    def _fake_snapshot_download(**kwargs):
        snap_dir.mkdir(parents=True, exist_ok=True)
        (snap_dir / "config.json").write_text(json.dumps({"id2label": {"0": "safe", "1": "phishing"}}), encoding="utf-8")
        (snap_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
        (snap_dir / "tokenizer_config.json").write_text("{}", encoding="utf-8")
        (snap_dir / "model.safetensors").write_bytes(weights_bytes)
        return str(snap_dir)

    with patch("huggingface_hub.snapshot_download", side_effect=_fake_snapshot_download) as mock_dl:
        res = provision_model(
            model_id=model_id,
            revision=revision,
            cache_dir=tmp_path,
            expected_sha256=expected_sha,
            skip_download=False,
            verify_load=False,
        )
    assert res["status"] == "ok"
    assert res["downloaded"] is True
    assert mock_dl.call_count == 1
    assert mock_dl.call_args.kwargs["revision"] == revision


# ---------- DEF-03: Single-owner Tier 3 error prefix ----------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_status,raw_text,err_msg,expected_cat",
    [
        (ProviderExecutionStatus.SUCCESS, "NOT JSON {{{", None, "AI_INVALID_RESPONSE"),
        (ProviderExecutionStatus.SUCCESS, "", None, "AI_INVALID_RESPONSE"),
        (ProviderExecutionStatus.TIMEOUT, "", "Request timed out", "AI_TIMEOUT"),
        (ProviderExecutionStatus.RATE_LIMITED, "", "429 Too Many Requests", "AI_RATE_LIMITED"),
        (ProviderExecutionStatus.AUTH_ERROR, "", "401 INVALID_API_KEY", "AI_PROVIDER_ERROR"),
    ],
)
async def test_def03_tier3_router_no_duplicate_error_prefix(raw_status, raw_text, err_msg, expected_cat):
    class _StubProvider:
        def __init__(self):
            self.capabilities = ProviderCapabilities(
                provider_id="stub", display_name="Stub", structured_output=True, vision=False, supported_models=["stub-1"]
            )

        def is_available(self):
            return True

        async def generate_analysis(self, *args, **kwargs):
            return ProviderRawResponse(
                provider_id="stub", model="stub-1", status=raw_status, raw_text=raw_text, error_message=err_msg
            )

    router = Tier3Router(primary_provider="stub", fallback_providers=[])
    router.register_provider("stub", _StubProvider())
    res = await router.route_and_execute(prompt="Synthetic prompt", original_body="Synthetic body")
    assert res.category == expected_cat
    prefix = f"Semantic analysis failed ({expected_cat}): "
    assert res.reasoning.startswith(prefix)
    assert res.reasoning.count(prefix) == 1
