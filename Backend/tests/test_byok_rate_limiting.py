"""
Regression tests for BYOK endpoint rate limiting, tenant isolation, and fail-safe behavior.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ai.credentials.schemas import TestConnectionResponse  # noqa: E402
from ai.router import router as ai_router  # noqa: E402
from auth.middleware import require_auth  # noqa: E402
from auth.models import User  # noqa: E402
from security.dependencies import limiter  # noqa: E402


def _make_user(user_id: str) -> User:
    return User(
        id=user_id,
        clerk_user_id=f"clerk_{user_id}",
        email=f"{user_id}@example.com",
        full_name="Test User",
        role="user",
        is_active=True,
    )


def _build_app(current_user: User | None) -> FastAPI:
    app = FastAPI()
    app.include_router(ai_router)
    if current_user is not None:
        app.dependency_overrides[require_auth] = lambda: current_user
    return app


@pytest.fixture(autouse=True)
def _reset_limiter_storage():
    storage = getattr(getattr(limiter, "_limiter", None), "storage", None)
    if storage and hasattr(storage, "reset"):
        storage.reset()
    yield
    if storage and hasattr(storage, "reset"):
        storage.reset()


def test_byok_credential_test_rate_limit_enforced_and_isolated_per_user(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BYOK_RATE_LIMIT_CREDENTIAL_TEST", "2/minute")
    mock_resp = TestConnectionResponse(
        ok=True,
        provider="openai",
        status="verified",
        message="ok",
        latency_ms=10.0,
        models=[],
    )

    with patch("ai.router.BYOKService.test_connection", new=AsyncMock(return_value=mock_resp)):
        app_a = _build_app(_make_user("user_rl_a"))
        client_a = TestClient(app_a)

        # 2 requests within limit succeed
        for _ in range(2):
            r = client_a.post("/api/v1/ai/credentials/test", json={"provider": "openai", "api_key": "sk-test-1234567890"})
            assert r.status_code == 200

        # 3rd request exceeds limit -> 429 with Retry-After
        r3 = client_a.post("/api/v1/ai/credentials/test", json={"provider": "openai", "api_key": "sk-test-1234567890"})
        assert r3.status_code == 429
        assert "Retry-After" in r3.headers
        assert r3.json()["detail"]["error_code"] == "RATE_LIMIT_EXCEEDED"

        # Different user has independent limit
        app_b = _build_app(_make_user("user_rl_b"))
        client_b = TestClient(app_b)
        rb = client_b.post("/api/v1/ai/credentials/test", json={"provider": "openai", "api_key": "sk-test-1234567890"})
        assert rb.status_code == 200


def test_byok_rate_limiter_fails_safely_when_storage_errors(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BYOK_RATE_LIMIT_CREDENTIAL_TEST", "1/minute")
    mock_resp = TestConnectionResponse(
        ok=True,
        provider="openai",
        status="verified",
        message="ok",
        latency_ms=10.0,
        models=[],
    )

    with (
        patch("ai.router.BYOKService.test_connection", new=AsyncMock(return_value=mock_resp)),
        patch.object(limiter._limiter, "hit", side_effect=ConnectionError("redis down")),
    ):
        app = _build_app(_make_user("user_rl_err"))
        client = TestClient(app)
        r = client.post("/api/v1/ai/credentials/test", json={"provider": "openai", "api_key": "sk-test-1234567890"})
        assert r.status_code == 200


def test_byok_unauthenticated_request_rejected_before_rate_limiter():
    app = _build_app(None)
    client = TestClient(app)
    r = client.post("/api/v1/ai/credentials/test", json={"provider": "openai", "api_key": "sk-test-1234567890"})
    assert r.status_code in (401, 403)
