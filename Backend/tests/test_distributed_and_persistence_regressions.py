"""
Regression tests for distributed state synchronization, SQL repository thread-pool
offloading, AuthService downgrade audit logging, and Gemini SDK modernization.
"""

from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from auth.models import UserInDB, UserRole, UserStatus, UserUpdate
from auth.service import AuthService
from circuit_breaker import CircuitBreaker, CircuitState
from gateway_circuit_wrapper import execute_tier3_with_circuit_breaker
from infrastructure.database import Base
from models.gateway_models import TierStatus
from repositories.factory import get_cache_backend, reset_repositories, set_user_repository
from repositories.in_memory import InMemoryUserRepository
from repositories.sql_repositories import SQLUserRepository
from tier_3.base import ProviderExecutionStatus
from tier_3.providers.gemini_provider import GeminiProvider
from tier_3.providers.ollama_provider import OllamaProvider


@pytest.mark.asyncio
async def test_circuit_breaker_redis_state_roundtrip_and_reset():
    store: dict[str, str] = {}

    async def fake_set(k, v, ex=None):
        store[k] = v

    async def fake_get(k):
        return store.get(k)

    async def fake_delete(k):
        return 1 if store.pop(k, None) is not None else 0

    redis_mock = MagicMock()
    redis_mock.set = AsyncMock(side_effect=fake_set)
    redis_mock.get = AsyncMock(side_effect=fake_get)
    redis_mock.delete = AsyncMock(side_effect=fake_delete)

    cb_worker1 = CircuitBreaker(failure_threshold=1, timeout=0.05, name="t3_dist")
    cb_worker1._redis_client = redis_mock

    async def failing():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await cb_worker1.call(failing)
    await asyncio.sleep(0.02)

    assert "circuit:t3_dist:state" in store
    payload = json.loads(store["circuit:t3_dist:state"])
    assert payload["state"] == "open"
    assert isinstance(payload["opened_at"], float)
    assert payload["failure_count"] == 1

    # Peer worker 2 starts CLOSED, waits past timeout, syncs from Redis -> HALF_OPEN probe succeeds -> CLOSED
    cb_worker2 = CircuitBreaker(failure_threshold=1, timeout=0.05, name="t3_dist")
    cb_worker2._redis_client = redis_mock
    await asyncio.sleep(0.07)

    async def healthy():
        return "ok"

    assert await cb_worker2.call(healthy) == "ok"
    assert cb_worker2.state == CircuitState.CLOSED

    await cb_worker2.async_reset()
    assert "circuit:t3_dist:state" not in store


@pytest.mark.asyncio
async def test_gateway_circuit_wrapper_unconfigured_provider_does_not_trip_breaker():
    cb = CircuitBreaker(failure_threshold=1, timeout=30.0, name="t3_unconf")
    mock_router = MagicMock()
    mock_router.has_available_provider.return_value = False

    with patch("gateway_circuit_wrapper.get_t3_router", return_value=mock_router):
        res = await execute_tier3_with_circuit_breaker(
            body="test email",
            circuit_breaker=cb,
            tier3_timeout=2,
        )

    assert res.status == TierStatus.FAILED
    assert res.category == "AI_UNAVAILABLE"
    assert cb.state == CircuitState.CLOSED
    assert cb.metrics.failed_requests == 0


@pytest.mark.asyncio
async def test_ollama_health_check_respects_env_flag(monkeypatch):
    monkeypatch.setenv("OLLAMA_ENABLED", "true")
    provider = OllamaProvider()
    assert provider.is_available() is True

    mock_resp = MagicMock(status_code=200)
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)

    with patch("tier_3.providers.ollama_provider.httpx.AsyncClient", return_value=mock_client):
        assert await provider.health_check() is True


@pytest.mark.asyncio
async def test_redis_cache_clear_prefix_uses_scan_iter(monkeypatch):
    reset_repositories()
    fake_client = MagicMock()

    async def fake_scan_iter(match=None, count=None):
        for k in ["scan:a", "scan:b"]:
            yield k

    fake_client.scan_iter = fake_scan_iter
    fake_client.delete = AsyncMock(return_value=2)
    fake_client.keys = AsyncMock(side_effect=AssertionError("blocking KEYS must not be called"))

    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    with patch("redis.asyncio.from_url", return_value=fake_client):
        cache = get_cache_backend()
        cleared = await cache.clear_prefix("scan:")
    assert cleared == 2
    fake_client.delete.assert_awaited_once_with("scan:a", "scan:b")
    reset_repositories()


@pytest.mark.asyncio
async def test_auth_service_update_logs_admin_downgrade_and_concurrent_sql_reads():
    reset_repositories()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    sql_repo = SQLUserRepository(session_factory)
    set_user_repository(sql_repo)

    try:
        admin_user = UserInDB(
            id="adm-1",
            clerk_user_id="clerk_adm_1",
            email="adm@example.com",
            full_name="Admin User",
            role=UserRole.ADMIN,
            status=UserStatus.ACTIVE,
        )
        await sql_repo.save(admin_user)

        with patch("auth.service.AuditLogger.log_event") as mock_audit:
            updated = await AuthService.update_user(
                "adm-1",
                UserUpdate(full_name="  Demoted User  ", role=UserRole.USER),
            )
            assert updated is not None
            assert updated.role == UserRole.USER
            assert updated.full_name == "Demoted User"
            mock_audit.assert_called_once()
            assert mock_audit.call_args.kwargs["event_type"] == "ADMIN_DOWNGRADE"

        # Concurrent async SQL lookups run cleanly via bounded thread pool
        results = await asyncio.gather(
            *(AuthService.get_user_by_id("adm-1") for _ in range(10))
        )
        assert len(results) == 10
        assert all(r is not None and r.id == "adm-1" for r in results)
    finally:
        reset_repositories()
        engine.dispose()


@pytest.mark.asyncio
async def test_gemini_provider_modern_google_genai_text_and_multimodal():
    provider = GeminiProvider(api_key="test_key")
    mock_client = MagicMock()
    mock_client.aio.models.generate_content = AsyncMock(
        return_value=SimpleNamespace(text=json.dumps({"threat_score": 15.0, "category": "Safe", "reasoning": "ok"}))
    )
    provider._client = mock_client

    text_res = await provider.generate_analysis("Check email", system_instruction="Be strict")
    assert text_res.status == ProviderExecutionStatus.SUCCESS
    assert "Safe" in (text_res.raw_text or "")

    mm_res = await provider.generate_multimodal_analysis(
        "Check screenshot",
        image_bytes=b"\x89PNG\r\n\x1a\n",
        mime_type="image/png",
    )
    assert mm_res.status == ProviderExecutionStatus.SUCCESS
    assert mock_client.aio.models.generate_content.await_count == 2


@pytest.mark.asyncio
async def test_sql_pool_concurrent_writes_isolation_and_shutdown(tmp_path):
    from datetime import datetime, timezone
    from infrastructure.database import _create_engine
    from models.gateway_models import (
        CleanStatus,
        DomainAnalysis,
        DomainStatus,
        GatewayScanResponse,
        ScoringWeights,
        ThreatAnalysisDetail,
        Tier1Result,
        Tier2Analysis,
        Tier2Result,
        Verdict,
    )
    from repositories.sql_repositories import SQLScanResultRepository, shutdown_db_executor

    db_file = tmp_path / "concurrent_pool.db"
    engine = _create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    sf = sessionmaker(autocommit=False, autoflush=False, bind=engine, expire_on_commit=False)

    user_repo = SQLUserRepository(sf)
    scan_repo = SQLScanResultRepository(sf)

    # Concurrent user creations on bounded executor with unique session per task
    now = datetime.now(timezone.utc)
    users = [
        UserInDB(
            id=f"cu-{i}",
            clerk_user_id=f"clerk_cu_{i}",
            email=f"cu{i}@example.com",
            full_name=f"Concurrent User {i}",
            role=UserRole.USER,
            status=UserStatus.ACTIVE,
            created_at=now,
            updated_at=now,
        )
        for i in range(12)
    ]
    await asyncio.gather(*(user_repo.save(u) for u in users))
    fetched = await asyncio.gather(*(user_repo.get_by_id(f"cu-{i}") for i in range(12)))
    assert all(u is not None for u in fetched)

    # Transaction isolation: duplicate email integrity failure does not corrupt prior committed rows
    dup = UserInDB(
        id="cu-dup",
        clerk_user_id="clerk_cu_dup",
        email="cu0@example.com",
        full_name="Dup",
        role=UserRole.USER,
        status=UserStatus.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    with pytest.raises(Exception):
        await user_repo.save(dup)
    assert await user_repo.get_by_id("cu-dup") is None
    assert await user_repo.get_by_id("cu-0") is not None

    # Shutdown & lazy re-creation of DB executor works cleanly
    shutdown_db_executor(wait=True)
    assert await user_repo.get_by_id("cu-1") is not None
    engine.dispose()


@pytest.mark.asyncio
async def test_gateway_scan_never_stays_permanently_incomplete_on_crash_or_exception(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from fastapi.testclient import TestClient
    import gateway
    from models.gateway_models import (
        CleanStatus,
        DomainAnalysis,
        DomainStatus,
        GatewayScanResponse,
        ScoringWeights,
        ThreatAnalysisDetail,
        Tier1Result,
        Tier2Analysis,
        Tier2Result,
        Verdict,
    )
    from repositories.factory import get_scan_audit_repository, set_scan_audit_repository, set_scan_result_repository
    from repositories.in_memory import InMemoryScanAuditRepository, InMemoryScanResultRepository

    scan_repo = InMemoryScanResultRepository()
    audit_repo = InMemoryScanAuditRepository()
    set_scan_result_repository(scan_repo)
    set_scan_audit_repository(audit_repo)
    monkeypatch.setenv("API_KEY", "test-gateway-key-review-123")

    try:
        stale_scan = GatewayScanResponse(
            scan_id="scan-stale-worker-crash",
            owner_id="api-key-caller",
            timestamp=datetime.now(timezone.utc) - timedelta(seconds=600),
            partial_score=42.0,
            final_score=None,
            verdict=Verdict.SUSPICIOUS,
            tier1=Tier1Result(score=20, execution_time_ms=1.0, evidence=[], status=CleanStatus.SUSPICIOUS),
            tier2=Tier2Result(
                score=42,
                execution_time_ms=2.0,
                domain_analysis=DomainAnalysis(status=DomainStatus.SUSPICIOUS, score=42.0),
                threat_analysis=Tier2Analysis(status=DomainStatus.SUSPICIOUS, score=42.0),
                threat_details=ThreatAnalysisDetail(threat_level=42, category="Phishing", reasoning="Test evidence"),
            ),
            tier3=None,
            tier3_status=TierStatus.PROCESSING,
            complete=False,
            layers_completed=2,
            combined_evidence=[],
            weights=ScoringWeights(),
            sender="a@example.com",
            subject="Check",
        )
        await scan_repo.save("scan-stale-worker-crash", stale_scan)
        gateway.scan_started_at.pop("scan-stale-worker-crash", None)

        client = TestClient(gateway.app)
        resp = client.get(
            "/gateway/status/scan-stale-worker-crash",
            headers={"X-API-Key": "test-gateway-key-review-123"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["complete"] is True
        assert body["tier3_status"] == "failed"

        # Unhandled finalizer exception also transitions scan to terminal failed state
        crash_scan = stale_scan.model_copy(
            update={"scan_id": "scan-unhandled-finalizer", "timestamp": datetime.now(timezone.utc)}
        )
        await scan_repo.save("scan-unhandled-finalizer", crash_scan)
        with patch.object(gateway, "fuse_detection_results", side_effect=RuntimeError("boom")):
            await gateway._finalize_tier3("scan-unhandled-finalizer", "a@example.com", "body", [], "subj")

        updated = await scan_repo.get("scan-unhandled-finalizer")
        assert updated is not None
        assert updated.complete is True
        assert updated.tier3_status == TierStatus.FAILED
    finally:
        reset_repositories()
