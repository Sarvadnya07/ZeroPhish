"""
End-to-end & unit tests for Groq BYOK integration.
Uses mocked HTTP responses for deterministic CI execution; optional live test
runs only when GROQ_TEST_API_KEY is explicitly provided in the environment.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ai.credentials.repository import InMemoryBYOKRepository, set_byok_repository  # noqa: E402
from ai.credentials.schemas import ProviderCredentialCreate, SemanticPreferencesUpdate  # noqa: E402
from ai.credentials.service import BYOKService  # noqa: E402
from ai.errors import BYOKErrorCode, BYOKProviderError  # noqa: E402
from ai.providers.registry import build_provider_adapter, get_provider_entry  # noqa: E402
from ai.router import router as ai_router  # noqa: E402
from ai.semantic.service import SemanticAnalysisService  # noqa: E402
from auth.middleware import require_auth  # noqa: E402
from auth.models import User  # noqa: E402
from models.gateway_models import TierStatus  # noqa: E402
from security.dependencies import limiter  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_repo_and_limiter():
    repo = InMemoryBYOKRepository()
    set_byok_repository(repo)
    storage = getattr(getattr(limiter, "_limiter", None), "storage", None)
    if storage and hasattr(storage, "reset"):
        storage.reset()
    yield repo
    if storage and hasattr(storage, "reset"):
        storage.reset()


def _make_user(user_id: str = "user_groq_1") -> User:
    return User(
        id=user_id,
        clerk_user_id=f"clerk_{user_id}",
        email=f"{user_id}@example.com",
        full_name="Groq Test User",
        role="user",
        is_active=True,
    )


def test_groq_registry_metadata():
    entry = get_provider_entry("groq")
    assert entry.id == "groq"
    assert entry.display_name == "Groq"
    assert entry.adapter_type == "openai_compatible"
    assert entry.default_base_url == "https://api.groq.com/openai/v1"
    assert entry.requires_custom_base_url is False
    assert entry.capabilities.structured_output is True
    assert entry.capabilities.model_discovery is True


@pytest.mark.asyncio
async def test_groq_model_discovery_and_generation_mocked():
    adapter = build_provider_adapter("groq", api_key="gsk_test_mock_key_123456")

    models_resp = httpx.Response(
        200,
        json={
            "data": [
                {"id": "llama-3.3-70b-versatile", "context_window": 131072},
                {"id": "llama-3.1-8b-instant", "context_window": 131072},
            ]
        },
    )
    chat_resp = httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "score": 88,
                                "category": "Credential",
                                "reasoning": "Urgent credential harvesting attempt.",
                                "flagged_phrases": ["verify immediately"],
                                "confidence": 0.91,
                                "requires_visual_check": False,
                            }
                        )
                    }
                }
            ],
            "usage": {"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165},
        },
    )

    with (
        patch.object(httpx.AsyncClient, "get", new=AsyncMock(return_value=models_resp)) as mock_get,
        patch.object(httpx.AsyncClient, "post", new=AsyncMock(return_value=chat_resp)) as mock_post,
    ):
        models = await adapter.list_models()
        assert len(models) == 2
        assert models[0].id == "llama-3.3-70b-versatile"
        assert models[0].provider == "groq"
        mock_get.assert_awaited_once()
        assert mock_get.call_args.args[0] == "https://api.groq.com/openai/v1/models"
        assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Bearer gsk_test_mock_key_123456"

        res = await adapter.generate(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": "Analyze this email"}],
        )
        assert res.provider == "groq"
        assert res.model == "llama-3.3-70b-versatile"
        assert res.token_usage == {"input_tokens": 120, "output_tokens": 45, "total_tokens": 165}
        mock_post.assert_awaited_once()
        assert mock_post.call_args.args[0] == "https://api.groq.com/openai/v1/chat/completions"
        assert mock_post.call_args.kwargs["json"]["response_format"] == {"type": "json_object"}


@pytest.mark.asyncio
async def test_groq_end_to_end_credential_to_semantic_analysis():
    user = _make_user("user_groq_e2e")
    app = FastAPI()
    app.include_router(ai_router)
    app.dependency_overrides[require_auth] = lambda: user
    client = TestClient(app)

    # 1. Save Groq credential without verify_on_save
    create_r = client.post(
        "/api/v1/ai/credentials",
        json={
            "provider": "groq",
            "label": "My Groq Key",
            "api_key": "gsk_e2e_secret_key_987654",
            "selected_model": "llama-3.3-70b-versatile",
            "verify_on_save": False,
        },
    )
    assert create_r.status_code == 201
    cred_data = create_r.json()
    assert cred_data["provider"] == "groq"
    assert "gsk_e2e_secret_key_987654" not in json.dumps(cred_data)
    cred_id = cred_data["id"]

    # 2. Enable external AI and set Groq as primary provider
    pref_r = client.put(
        "/api/v1/ai/preferences",
        json={
            "external_ai_enabled": True,
            "redact_pii": True,
            "mode": "manual",
            "primary_credential_id": cred_id,
            "primary_model": "llama-3.3-70b-versatile",
        },
    )
    assert pref_r.status_code == 200

    # 3. Execute semantic analysis through Groq (mocked HTTP)
    chat_resp = httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "threat_score": 82,
                                "category": "Credential",
                                "reasoning": "Suspicious urgency and credential request.",
                                "flagged_phrases": ["reset password now"],
                                "confidence": 0.85,
                                "requires_visual_check": False,
                            }
                        )
                    }
                }
            ],
            "usage": {"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
        },
    )
    with (
        patch("ai.providers.openai_compatible.resolve_safe_target", return_value=(True, "104.18.0.1", None)),
        patch.object(httpx.AsyncClient, "post", new=AsyncMock(return_value=chat_resp)),
    ):
        t3 = await SemanticAnalysisService.analyze_for_user(
            user_id=user.id,
            body="Please reset password now for user@example.com",
            sender="security@example.com",
            subject="Urgent",
        )
        assert t3 is not None
        assert t3.status == TierStatus.COMPLETE, f"Failed: {t3.reasoning}"
        assert t3.provider == "groq"
        assert t3.model == "llama-3.3-70b-versatile"
        assert t3.score == 82

    # 4. Verify usage attribution logged
    usage_r = client.get("/api/v1/ai/usage")
    assert usage_r.status_code == 200
    usage = usage_r.json()
    assert usage["total_requests"] == 1
    assert usage["recent_logs"][0]["provider"] == "groq"
    assert usage["recent_logs"][0]["model"] == "llama-3.3-70b-versatile"


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("GROQ_TEST_API_KEY"), reason="GROQ_TEST_API_KEY not set")
async def test_groq_live_connection_optional():
    adapter = build_provider_adapter("groq", api_key=os.environ["GROQ_TEST_API_KEY"])
    health = await adapter.validate_credentials()
    assert health.ok is True
    assert len(health.discovered_models) > 0
