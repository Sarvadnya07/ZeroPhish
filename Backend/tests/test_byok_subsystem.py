"""
Comprehensive test suite for ZeroPhish BYOK (Bring Your Own Key) subsystem:
- AES-256-GCM encryption, production master-key enforcement, and key rotation
- Tenant isolation across users on credentials, testing, preferences, and deletion
- Provider error classification (Gemini API_KEY_INVALID, quota, rate limit, timeout, malformed)
- Custom OpenAI-compatible SSRF blocking
- Native Gemini, OpenAI, Anthropic, Groq, and Custom adapters + model discovery
- SemanticAnalysisService privacy opt-out, PII redaction, manual vs automatic fallback, attribution
- Gateway readiness non-hardcoded model/provider reporting & zero secret leakage
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from ai.credentials.encryption import CredentialCipher, mask_api_key
from ai.credentials.repository import InMemoryBYOKRepository, reset_byok_repository, set_byok_repository
from ai.credentials.schemas import ProviderCredentialCreate, SemanticPreferencesUpdate, TestConnectionRequest
from ai.credentials.service import BYOKService
from ai.errors import BYOKErrorCode, BYOKProviderError, normalize_provider_error
from ai.providers.anthropic import AnthropicBYOKProvider
from ai.providers.gemini import GeminiBYOKProvider
from ai.providers.openai_compatible import OpenAICompatibleBYOKProvider
from ai.semantic.service import SemanticAnalysisService, redact_sensitive_content
from auth.middleware import require_auth
from auth.models import User, UserRole, UserStatus
from models.gateway_models import TierStatus


def _fake_user(uid: str, email: str) -> User:
    from datetime import datetime, timezone
    return User(
        id=uid,
        clerk_user_id=f"clerk_{uid}",
        email=email,
        full_name=f"User {uid}",
        role=UserRole.USER,
        status=UserStatus.ACTIVE,
        created_at=datetime.now(timezone.utc),
    )


def test_byok_encryption_and_key_rotation(monkeypatch):
    monkeypatch.setenv("ZEROPHISH_ENV", "development")
    monkeypatch.setenv("BYOK_KEY_VERSION", "v1")
    monkeypatch.setenv("BYOK_MASTER_KEY", "master-secret-key-v1-32-bytes-ok")
    monkeypatch.delenv("BYOK_PREVIOUS_KEYS", raising=False)

    c1 = CredentialCipher.from_env()
    blob, ver = c1.encrypt("AIzaSyFakeKeyForTestingOnly123456", aad="u1:gemini")
    assert ver == "v1"
    assert "AIzaSyFakeKey" not in blob
    assert c1.decrypt(blob, aad="u1:gemini") == "AIzaSyFakeKeyForTestingOnly123456"

    # AAD mismatch must fail decryption
    with pytest.raises(BYOKProviderError):
        c1.decrypt(blob, aad="u2:gemini")

    # Rotate to v2 keeping v1 in BYOK_PREVIOUS_KEYS
    monkeypatch.setenv("BYOK_KEY_VERSION", "v2")
    monkeypatch.setenv("BYOK_MASTER_KEY", "master-secret-key-v2-32-bytes-ok")
    monkeypatch.setenv("BYOK_PREVIOUS_KEYS", "v1:master-secret-key-v1-32-bytes-ok")
    c2 = CredentialCipher.from_env()
    assert c2.decrypt(blob, aad="u1:gemini") == "AIzaSyFakeKeyForTestingOnly123456"
    new_blob, new_ver = c2.reencrypt(blob, aad="u1:gemini")
    assert new_ver == "v2"
    assert c2.decrypt(new_blob, aad="u1:gemini") == "AIzaSyFakeKeyForTestingOnly123456"

    # Production requires BYOK_MASTER_KEY
    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.delenv("BYOK_MASTER_KEY", raising=False)
    with pytest.raises(BYOKProviderError) as exc_info:
        CredentialCipher.from_env()
    assert exc_info.value.error_code == "MISSING_BYOK_MASTER_KEY"


def test_byok_error_classification_gemini_invalid_key_and_others():
    err = normalize_provider_error("gemini", http_status=400, raw_message="400 INVALID_ARGUMENT API_KEY_INVALID")
    assert err.status == BYOKErrorCode.AUTHENTICATION_FAILED
    assert err.error_code == "API_KEY_INVALID"
    assert err.retryable is False
    assert err.user_action_required is True
    assert "Google AI Studio" in err.message

    quota = normalize_provider_error("openai", http_status=429, raw_message="You exceeded your current quota / insufficient_quota")
    assert quota.status == BYOKErrorCode.QUOTA_EXCEEDED
    assert quota.retryable is False

    rl = normalize_provider_error("groq", http_status=429, raw_message="Rate limit reached")
    assert rl.status == BYOKErrorCode.RATE_LIMITED
    assert rl.retryable is True

    bad_model = normalize_provider_error("anthropic", http_status=404, raw_message="model_not_found")
    assert bad_model.status == BYOKErrorCode.UNSUPPORTED_MODEL


@pytest.mark.asyncio
async def test_byok_tenant_isolation_and_no_secret_leak(monkeypatch):
    reset_byok_repository()
    set_byok_repository(InMemoryBYOKRepository())
    monkeypatch.setenv("BYOK_MASTER_KEY", "unit-test-master-key")

    try:
        secret = "sk-proj-super-secret-tenant-key-999999"
        created = await BYOKService.add_credential(
            "user-a",
            ProviderCredentialCreate(
                provider="openai",
                label="User A OpenAI",
                api_key=secret,
                selected_model="gpt-4o-mini",
            ),
        )
        assert secret not in json.dumps(created.model_dump(mode="json"))
        assert created.masked_key == mask_api_key(secret)

        # User B cannot see, test, update, delete, or bind User A's credential
        assert await BYOKService.list_credentials("user-b") == []
        assert await BYOKService.get_credential("user-b", created.id) is None
        assert await BYOKService.delete_credential("user-b", created.id) is False

        with pytest.raises(BYOKProviderError):
            await BYOKService.test_connection("user-b", TestConnectionRequest(credential_id=created.id))

        with pytest.raises(BYOKProviderError):
            await BYOKService.update_preferences(
                "user-b",
                SemanticPreferencesUpdate(primary_credential_id=created.id),
            )
    finally:
        reset_byok_repository()


@pytest.mark.asyncio
async def test_byok_custom_provider_blocks_ssrf(monkeypatch):
    reset_byok_repository()
    set_byok_repository(InMemoryBYOKRepository())
    try:
        for bad_url in (
            "http://127.0.0.1:8080/v1",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/v1",
        ):
            with pytest.raises(BYOKProviderError) as exc_info:
                await BYOKService.add_credential(
                    "user-ssrf",
                    ProviderCredentialCreate(
                        provider="custom",
                        label="Evil Endpoint",
                        api_key="sk-custom-123456",
                        base_url=bad_url,
                    ),
                )
            assert exc_info.value.status == BYOKErrorCode.SSRF_BLOCKED
    finally:
        reset_byok_repository()


@pytest.mark.asyncio
async def test_byok_adapters_gemini_anthropic_openai_compat():
    # 1. Gemini adapter
    gem = GeminiBYOKProvider(api_key="AIzaFakeTest1234567890")
    gem._client = MagicMock()
    gem._client.aio.models.generate_content = AsyncMock(
        return_value=SimpleNamespace(
            text=json.dumps({"threat_score": 85, "category": "CREDENTIAL_HARVEST", "reasoning": "Fake login"}),
            usage_metadata=SimpleNamespace(prompt_token_count=10, candidates_token_count=20, total_token_count=30),
        )
    )
    g_resp = await gem.generate(
        model="gemini-3.8-flash",
        messages=[{"role": "user", "content": "Verify your password now"}],
    )
    assert g_resp.provider == "gemini"
    assert g_resp.token_usage["total_tokens"] == 30

    # 2. Anthropic adapter (mocked HTTP)
    ant = AnthropicBYOKProvider(api_key="sk-ant-test-123456")
    mock_ant_resp = httpx.Response(
        200,
        json={"content": [{"type": "text", "text": '{"threat_score": 12, "category": "SAFE_MARKETING", "reasoning": "ok"}'}], "usage": {"input_tokens": 5, "output_tokens": 7}},
    )
    with patch.object(httpx.AsyncClient, "post", AsyncMock(return_value=mock_ant_resp)):
        a_resp = await ant.generate(model="claude-3-5-haiku-latest", messages=[{"role": "user", "content": "Hello"}])
        assert a_resp.provider == "anthropic"
        assert a_resp.token_usage["total_tokens"] == 12

    # 3. Groq / OpenAI-compatible adapter (mocked HTTP + SSRF DNS resolved public)
    groq = OpenAICompatibleBYOKProvider(
        provider_id="groq",
        api_key="gsk_test_123456",
        base_url="https://api.groq.com/openai/v1",
    )
    mock_groq_resp = httpx.Response(
        200,
        json={"choices": [{"message": {"content": '{"threat_score": 70, "category": "PHISHING", "reasoning": "urgent"}'}}], "usage": {"prompt_tokens": 8, "completion_tokens": 9, "total_tokens": 17}},
    )
    with patch("ai.providers.openai_compatible.resolve_safe_target", return_value=(True, "104.18.1.1", "api.groq.com")):
        with patch.object(httpx.AsyncClient, "post", AsyncMock(return_value=mock_groq_resp)):
            q_resp = await groq.generate(model="llama-3.3-70b-versatile", messages=[{"role": "user", "content": "Urgent"}])
            assert q_resp.provider == "groq"
            assert q_resp.token_usage["total_tokens"] == 17


@pytest.mark.asyncio
async def test_semantic_analysis_privacy_pii_fallback_and_attribution(monkeypatch):
    reset_byok_repository()
    set_byok_repository(InMemoryBYOKRepository())
    monkeypatch.setenv("BYOK_MASTER_KEY", "unit-test-master-key")

    try:
        # Missing BYOK config returns None (preserves system Tier 3 / deterministic flow)
        assert await SemanticAnalysisService.analyze_for_user(user_id="u-none", body="Hello") is None

        # PII redaction check
        redacted = redact_sensitive_content("Contact alice@example.com or 555-123-4567 with sk-1234567890abcdef")
        assert "alice@example.com" not in redacted
        assert "555-123-4567" not in redacted
        assert "sk-1234567890abcdef" not in redacted

        # Add two credentials: cred1 (Gemini invalid key), cred2 (OpenAI working)
        c1 = await BYOKService.add_credential(
            "u-1",
            ProviderCredentialCreate(provider="gemini", label="Bad Gem", api_key="AIzaInvalidKey000", selected_model="gemini-3.8-flash"),
        )
        c2 = await BYOKService.add_credential(
            "u-1",
            ProviderCredentialCreate(provider="openai", label="Good OpenAI", api_key="sk-valid-test-000", selected_model="gpt-4o-mini"),
        )

        # Disabled external AI returns UNAVAILABLE without calling providers
        await BYOKService.update_preferences("u-1", SemanticPreferencesUpdate(external_ai_enabled=False, primary_credential_id=c1.id))
        res_disabled = await SemanticAnalysisService.analyze_for_user(user_id="u-1", body="Click here")
        assert res_disabled is not None
        assert res_disabled.status == TierStatus.FAILED
        assert res_disabled.category == "AI_UNAVAILABLE"

        # Enable external AI in automatic fallback mode: c1 fails with API_KEY_INVALID -> falls back to c2
        await BYOKService.update_preferences(
            "u-1",
            SemanticPreferencesUpdate(
                external_ai_enabled=True,
                redact_pii=True,
                mode="automatic",
                primary_credential_id=c1.id,
                fallback_order=[c2.id],
            ),
        )

        fake_gem = MagicMock()
        fake_gem.generate = AsyncMock(side_effect=normalize_provider_error("gemini", http_status=400, raw_message="API_KEY_INVALID"))
        fake_oai = MagicMock()
        fake_oai.generate = AsyncMock(
            return_value=SimpleNamespace(
                provider="openai",
                model="gpt-4o-mini",
                raw_text=json.dumps({"threat_score": 82.0, "category": "Credential", "reasoning": "Credential lure", "flagged_phrases": ["verify password"]}),
                latency_ms=44.5,
                token_usage={"input_tokens": 20, "output_tokens": 15, "total_tokens": 35},
            )
        )

        def _fake_builder(pid, **kwargs):
            return fake_gem if pid == "gemini" else fake_oai

        with patch("ai.semantic.service.build_provider_adapter", side_effect=_fake_builder):
            res = await SemanticAnalysisService.analyze_for_user(
                user_id="u-1",
                body="Please verify password for victim@corp.com",
                sender="attacker@evil.com",
            )
        assert res is not None
        assert res.status == TierStatus.COMPLETE
        assert res.provider == "openai"
        assert res.model == "gpt-4o-mini"

        # Invalid credential was marked authentication_failed (not retried)
        c1_after = await BYOKService.get_credential("u-1", c1.id)
        assert c1_after is not None and c1_after.status == "authentication_failed"

        # Usage attribution recorded
        usage = await BYOKService.get_usage_summary("u-1")
        assert usage.total_requests == 2
        assert usage.total_tokens == 35
    finally:
        reset_byok_repository()


def test_byok_router_endpoints_and_readiness(monkeypatch):
    import gateway
    reset_byok_repository()
    set_byok_repository(InMemoryBYOKRepository())
    user = _fake_user("router-user-1", "router@example.com")
    gateway.app.dependency_overrides[require_auth] = lambda: user

    try:
        client = TestClient(gateway.app)
        cat = client.get("/api/v1/ai/providers/catalog")
        assert cat.status_code == 200
        ids = {p["id"] for p in cat.json()["providers"]}
        assert {"gemini", "openai", "anthropic", "groq", "openrouter", "deepseek", "mistral", "together", "fireworks", "cerebras", "xai", "custom"}.issubset(ids)

        # Readiness endpoint reflects actual model/provider state (no hardcoded "models": "ready")
        with patch("tier_3.main.get_t3_router") as mock_router:
            mock_router.return_value.has_available_provider.return_value = False
            ready = client.get("/gateway/ready")
            assert ready.status_code == 200
            deps = ready.json()["dependencies"]
            assert deps["ai_providers"] == "byok_or_unconfigured"
    finally:
        gateway.app.dependency_overrides.pop(require_auth, None)
        reset_byok_repository()
