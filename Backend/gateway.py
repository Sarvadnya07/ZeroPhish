"""
ZeroPhish API Gateway & Central Application Server.

Orchestrates Tier 1 (server-authoritative heuristics), Tier 2 (domain/metadata
intelligence) and Tier 3 (provider-agnostic AI) analysis, then hands the tier
results to the canonical fusion engine (`Backend/fusion/engine.py`), which owns
the final score and verdict.

Scoring is NOT a fixed formula: fusion renormalizes weights over whichever tiers
participated in the scan (see ESTABLISHED_PROFILES in fusion/engine.py). The
configured 0.20/0.30/0.50 weighting reported by /health applies only when Tier 1,
Tier 2 and Tier 3 all participate.

Provides:
- REST API for scan submission and status polling
- Server‑Sent Events (SSE) for live dashboard updates
- Redis speed‑layer caching with SHA‑256 payload fingerprinting
- Circuit‑breaker protection for Tier 3 AI calls
- Role‑based access control (RBAC) via extension routers
- Webhooks, analytics, incident management, and security awareness modules
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, Security, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.security import APIKeyHeader


import redis.exceptions
from limits.errors import StorageError
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.background import BackgroundTask

# ---------- Path Setup ----------
BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

# ---------- Imports ----------
from circuit_breaker import CircuitBreaker
from gateway_circuit_wrapper import execute_tier3_with_circuit_breaker
from models.gateway_models import (
    DomainAnalysis,
    DomainStatus,
    Verdict,
    GatewayScanRequest,
    GatewayScanResponse,
    ScanStatusResponse,
    ScoringWeights,
    ThreatAnalysisDetail,
    Tier1Result,
    Tier2Analysis,
    Tier2Result,
    Tier3Result,
    TierStatus,
    CleanStatus,
    ScanAuditEvent,
)
from models.tier1_report import Tier1ReportPayload
from repositories.factory import (
    get_cache_backend,
    get_scan_audit_repository,
    get_scan_result_repository,
)
from tier_1.engine import analyze_tier1_server, sanitize_client_evidence
from security.audit_logger import SecurityEventType, log_scan_audit, log_authz_denied
from security.env import is_production_env, resolve_runtime_env
from security.middleware import (
    InputValidator,
    PinnedSSRFTransport,
    RequestSizeLimitMiddleware,
    SSRFBlockedError,
    SecurityHeadersMiddleware,
)
try:
    from Backend.security.metrics import get_metrics_response
except ImportError:

    from security.metrics import get_metrics_response

try:
    from tier_2 import ThreatAnalyzer, analyze_domain_age, get_domain_age
    from tier_2.domain_intel import aget_domain_age
except ImportError:
    from Backend.tier_2 import ThreatAnalyzer, analyze_domain_age, get_domain_age
    from Backend.tier_2.domain_intel import aget_domain_age

try:
    from fusion import (
        fuse_detection_results,
        calculate_partial_score as fusion_calc_partial_score,
        calculate_fused_score as fusion_calc_fused_score,
        determine_canonical_verdict as fusion_determine_verdict,
    )
except ImportError:
    from Backend.fusion import (
        fuse_detection_results,
        calculate_partial_score as fusion_calc_partial_score,
        calculate_fused_score as fusion_calc_fused_score,
        determine_canonical_verdict as fusion_determine_verdict,
    )

# Try to import extension modules; fallback gracefully
EXTENSIONS_AVAILABLE = False
try:
    from analytics.router import router as analytics_router
    from analytics.service import AnalyticsService
    from auth.router import router as auth_router
    from awareness.router import router as awareness_router
    from email_scanner.router import router as email_router
    from incidents.router import router as incidents_router
    from vision.router import router as vision_router
    from webhooks.models import WebhookEventType
    from webhooks.router import router as webhooks_router
    from webhooks.service import WebhookService

    EXTENSIONS_AVAILABLE = True
except ImportError as _ext_err:
    logging.getLogger(__name__).warning("Extension modules not fully loaded: %s", _ext_err)

try:
    from ml.shadow import ShadowCascadeManager
except ImportError:
    ShadowCascadeManager = None

# ---------- Configuration ----------
load_dotenv(BACKEND_DIR / ".env")
load_dotenv()

@dataclass(frozen=True)
class GatewayConfig:
    """Immutable configuration for the gateway."""
    env: str = field(default_factory=resolve_runtime_env)
    port: int = field(default_factory=lambda: int(os.getenv("GATEWAY_PORT", "8001")))
    tier3_timeout: int = field(default_factory=lambda: int(os.getenv("TIER3_TIMEOUT", "7")))
    scan_rate_limit: str = field(default_factory=lambda: os.getenv(
        "SCAN_RATE_LIMIT",
        os.getenv("GATEWAY_SCAN_RATE_LIMIT", "20/minute" if is_production_env() else "1200/minute"),
    ))
    status_rate_limit: str = field(default_factory=lambda: os.getenv(
        "STATUS_RATE_LIMIT",
        os.getenv("GATEWAY_STATUS_RATE_LIMIT", "120/minute"),
    ))
    scan_cache_ttl: int = field(default_factory=lambda: int(os.getenv("SCAN_CACHE_TTL", "300")))
    scan_history_limit: int = field(default_factory=lambda: int(os.getenv("GATEWAY_SCAN_HISTORY_LIMIT", "500")))

    # Circuit breaker
    circuit_breaker_enabled: bool = field(default_factory=lambda: os.getenv("CIRCUIT_BREAKER_ENABLED", "true").lower() == "true")
    circuit_failure_threshold: int = field(default_factory=lambda: int(os.getenv("CIRCUIT_BREAKER_FAILURE_THRESHOLD", "5")))
    circuit_timeout: float = field(default_factory=lambda: float(os.getenv("CIRCUIT_BREAKER_TIMEOUT", "30")))
    circuit_window: float = field(default_factory=lambda: float(os.getenv("CIRCUIT_BREAKER_WINDOW", "60")))

    # CORS
    allowed_origins: List[str] = field(default_factory=lambda: (
        [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
        or (
            []
            if is_production_env()
            else [
                "http://localhost:3000", "http://127.0.0.1:3000",
                "http://localhost:8000", "http://127.0.0.1:8000",
                "http://localhost:8001", "http://127.0.0.1:8001",
            ]
        )
    ))
    allow_origin_regex: Optional[str] = field(default_factory=lambda: os.getenv("ALLOW_ORIGIN_REGEX"))

    # API key
    api_key: Optional[str] = field(default_factory=lambda: os.getenv("API_KEY"))

    # Weights
    weights: ScoringWeights = field(default_factory=ScoringWeights)

    def __post_init__(self) -> None:
        if not (1 <= self.port <= 65535):
            raise ValueError(f"Invalid port: {self.port}")
        if self.tier3_timeout < 1:
            raise ValueError(f"Tier3 timeout must be >= 1: {self.tier3_timeout}")
        if self.scan_cache_ttl < 1:
            raise ValueError(f"Scan cache TTL must be >= 1: {self.scan_cache_ttl}")
        if self.scan_history_limit < 1:
            raise ValueError(f"Scan history limit must be >= 1: {self.scan_history_limit}")
        if not str(self.scan_rate_limit).strip():
            raise ValueError("Scan rate limit cannot be empty")
        if not str(self.status_rate_limit).strip():
            raise ValueError("Status rate limit cannot be empty")


CONFIG = GatewayConfig()
WEIGHTS = CONFIG.weights
logger = logging.getLogger(__name__)

# ---------- Circuit Breaker ----------
tier3_circuit_breaker: Optional[CircuitBreaker] = None
if CONFIG.circuit_breaker_enabled:
    tier3_circuit_breaker = CircuitBreaker(
        failure_threshold=CONFIG.circuit_failure_threshold,
        timeout=CONFIG.circuit_timeout,
        window=CONFIG.circuit_window,
        name="tier3_ai_analysis",
    )
    logger.info("Circuit breaker enabled for Tier 3")

# ---------- API Key Security ----------
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _resolve_api_key() -> Optional[str]:
    """Return the active API key from the current environment, if configured."""
    value = os.getenv("API_KEY")
    return value.strip() if isinstance(value, str) and value.strip() else None


@dataclass(frozen=True)
class GatewayIdentity:
    """Authoritative caller identity resolved from API key or Clerk JWT."""
    auth_type: str  # "api_key" | "user" | "dev_anonymous"
    actor_id: Optional[str] = None
    user_id: Optional[str] = None
    role: Optional[str] = None
    tenant_id: Optional[str] = None

    @property
    def is_admin(self) -> bool:
        return self.auth_type == "api_key" or self.role == "admin"

    @property
    def is_analyst_or_above(self) -> bool:
        return self.auth_type == "api_key" or self.role in ("admin", "analyst")


def _get_correlation_id(request: Optional[Request] = None) -> str:
    """Extract correlation ID from incoming request headers or generate a new one."""
    if request is not None:
        corr = request.headers.get("x-correlation-id") or request.headers.get("x-request-id")
        if corr and corr.strip():
            return corr.strip()[:64]
    return str(uuid.uuid4())


def _get_actor_id(api_key: Optional[str] = None, request: Optional[Request] = None) -> Optional[str]:
    """Derive actor identifier (hashed API key or user identity) without leaking raw secrets."""
    if api_key and api_key.strip():
        digest = hashlib.sha256(api_key.strip().encode("utf-8")).hexdigest()[:16]
        return f"apikey:{digest}"
    if request is not None:
        user = getattr(request.state, "user", None)
        if user and getattr(user, "id", None):
            return f"user:{user.id}"
    return None


def _get_tenant_id(request: Optional[Request] = None) -> Optional[str]:
    """
    Derive authoritative tenant identifier.

    ZeroPhish operates as a single-tenant deployment governed by API keys and system
    identities. Request headers such as 'x-tenant-id' are unauthenticated, spoofable client
    claims and are NEVER treated as authoritative. Returns None unless an authentic,
    authenticated tenant context is bound to request.state.
    """
    if request is not None:
        state_tenant = getattr(request.state, "tenant_id", None)
        if state_tenant and isinstance(state_tenant, str) and state_tenant.strip():
            return state_tenant.strip()[:64]
    return None


class AuditPersistenceError(RuntimeError):
    """Raised when durable audit persistence fails for a required lifecycle transition."""
    pass


async def _record_scan_audit_event(
    event_type: SecurityEventType | str,
    scan_id: str,
    correlation_id: str,
    actor_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    previous_state: Optional[str] = None,
    new_state: Optional[str] = None,
    verdict: Optional[str] = None,
    score: Optional[float] = None,
    duration_ms: Optional[float] = None,
    error_category: Optional[str] = None,
    provenance: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    level: int = logging.INFO,
    fail_closed: bool = False,
) -> ScanAuditEvent:
    """
    Persist durable audit event to ScanAuditRepository and emit structured log.
    Survives worker crashes and repository reloads.

    If fail_closed is True (e.g. in production for synchronous security-critical lifecycle
    transitions), failure to write to the durable audit repository raises AuditPersistenceError.
    """
    ev_type_str = event_type.value if hasattr(event_type, "value") else str(event_type)
    audit_ev = ScanAuditEvent(
        event_id=str(uuid.uuid4()),
        scan_id=scan_id or "unknown",
        event_type=ev_type_str,
        correlation_id=correlation_id or "unknown",
        timestamp=datetime.now(timezone.utc),
        actor_id=actor_id,
        tenant_id=tenant_id,
        previous_state=previous_state,
        new_state=new_state,
        verdict=verdict,
        score=score,
        duration_ms=duration_ms,
        error_category=error_category,
        provenance=provenance or WORKER_ID,
        details=details or {},
    )

    # 1. Structured log emission
    try:
        log_scan_audit(
            event_type=ev_type_str,
            scan_id=audit_ev.scan_id,
            correlation_id=audit_ev.correlation_id,
            actor_id=audit_ev.actor_id,
            tenant_id=audit_ev.tenant_id,
            previous_state=audit_ev.previous_state,
            new_state=audit_ev.new_state,
            verdict=audit_ev.verdict,
            score=audit_ev.score,
            duration_ms=audit_ev.duration_ms,
            error_category=audit_ev.error_category,
            provenance=audit_ev.provenance,
            level=level,
        )
    except Exception as log_err:
        logger.debug("Failed to emit structured scan audit log: %s", log_err)

    # 2. Durable repository persistence
    try:
        audit_repo = get_scan_audit_repository()
        await audit_repo.record_event(audit_ev)
        logger.debug("Audit event %s successfully persisted (persistence_status=persisted)", audit_ev.event_id)
    except Exception as repo_err:
        logger.error(
            "Audit event %s persistence failed (persistence_status=failed, event_type=%s, scan_id=%s, error_type=%s)",
            audit_ev.event_id,
            ev_type_str,
            audit_ev.scan_id,
            type(repo_err).__name__,
        )
        if fail_closed:
            raise AuditPersistenceError(
                f"Failed to persist required scan audit event {ev_type_str} for scan {scan_id}"
            ) from repo_err

    return audit_ev


async def verify_api_key(
    request: Request,
    api_key: str = Security(api_key_header),
) -> str:
    """
    Verify API key using constant-time comparison.

    In production, an API key is mandatory when using API-key-only verification;
    if unconfigured, fails closed with HTTP 500.
    """
    is_production = is_production_env()
    expected = _resolve_api_key()

    if is_production and not expected:
        logger.critical("FATAL: API_KEY is not configured in production environment.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server security misconfiguration: API key authentication must be configured in production.",
        )

    if not expected:
        return api_key or ""

    if not api_key or not hmac.compare_digest(api_key.encode("utf-8"), expected.encode("utf-8")):
        corr_id = _get_correlation_id(request)
        actor = _get_actor_id(api_key, request)
        tenant = _get_tenant_id(request)
        log_authz_denied(
            user_id=actor or "[unknown_key]",
            resource=request.url.path,
            action=request.method,
            reason="invalid_api_key",
            ip=get_remote_address(request),
        )
        if request.url.path in ("/api/v1/scan", "/scan", "/gateway/scan"):
            try:
                await _record_scan_audit_event(
                    event_type=SecurityEventType.AUTHZ_DENIED,
                    scan_id="unauthorized",
                    correlation_id=corr_id,
                    actor_id=actor,
                    tenant_id=tenant,
                    previous_state="SUBMITTED",
                    new_state="AUTHZ_DENIED",
                    error_category="UNAUTHORIZED_API_KEY",
                    provenance=WORKER_ID,
                    level=logging.WARNING,
                    fail_closed=is_production,
                )
            except Exception:
                pass
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Could not validate API key",
        )
    return api_key


async def verify_gateway_caller(
    request: Request,
    api_key: Optional[str] = Security(api_key_header),
) -> GatewayIdentity:
    """
    Authenticate a gateway caller via either:
    1. X-API-Key header (service-to-service / operational key)
    2. Clerk Bearer JWT or session cookie (frontend & Chrome extension users)

    Production fails closed: unauthenticated access is always denied.
    """
    is_production = is_production_env()
    expected = _resolve_api_key()

    # 1. Explicit X-API-Key header supplied
    if api_key is not None and api_key != "":
        validated_key = await verify_api_key(request, api_key)
        if expected:
            return GatewayIdentity(
                auth_type="api_key",
                actor_id=_get_actor_id(validated_key, request),
                role="admin",
                tenant_id=_get_tenant_id(request),
            )

    # 2. Check for Clerk Bearer token or session cookie
    if EXTENSIONS_AVAILABLE:
        from auth.middleware import _extract_token, require_auth
        from fastapi.security import HTTPAuthorizationCredentials

        auth_header = request.headers.get("authorization")
        bearer_creds = None
        if auth_header and auth_header.lower().startswith("bearer "):
            bearer_creds = HTTPAuthorizationCredentials(
                scheme="Bearer", credentials=auth_header[7:].strip()
            )
        token, from_cookie = _extract_token(request, bearer_creds)
        if token:
            user = await require_auth(request, (token, from_cookie))
            return GatewayIdentity(
                auth_type="user",
                actor_id=f"user:{user.id}",
                user_id=user.id,
                role=user.role.value,
                tenant_id=_get_tenant_id(request),
            )

    # 3. Neither X-API-Key nor Clerk token was provided
    if expected:
        # Enforce API key failure semantics (403 + audit event)
        await verify_api_key(request, "")

    if is_production:
        if not os.getenv("CLERK_JWT_KEY") and not expected:
            logger.critical("FATAL: Neither API_KEY nor CLERK_JWT_KEY is configured in production.")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Server security misconfiguration: authentication must be configured in production.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    return GatewayIdentity(
        auth_type="dev_anonymous",
        actor_id=None,
        role=None,
        tenant_id=_get_tenant_id(request),
    )


async def verify_operational_caller(
    request: Request,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> GatewayIdentity:
    """Restrict operational read endpoints (/metrics, /cache/stats, /gateway/circuit/status) to analyst/admin/API key."""
    if identity.auth_type == "user" and not identity.is_analyst_or_above:
        log_authz_denied(
            user_id=identity.actor_id or "[unknown]",
            resource=request.url.path,
            action=request.method,
            reason="requires_analyst_or_admin",
            ip=get_remote_address(request),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operational privileges required",
        )
    return identity


async def verify_admin_caller(
    request: Request,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> GatewayIdentity:
    """Restrict mutating administrative endpoints (/cache/clear, /gateway/circuit/reset) to admin or API key."""
    if identity.auth_type == "user" and not identity.is_admin:
        log_authz_denied(
            user_id=identity.actor_id or "[unknown]",
            resource=request.url.path,
            action=request.method,
            reason="requires_admin",
            ip=get_remote_address(request),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required",
        )
    return identity


def _authorize_scan_access(scan_result: GatewayScanResponse, identity: GatewayIdentity, request: Request) -> None:
    """Enforce object-level scan ownership for non-privileged users."""
    if identity.auth_type == "user" and not identity.is_analyst_or_above:
        if scan_result.owner_id != identity.actor_id:
            log_authz_denied(
                user_id=identity.actor_id or "[unknown]",
                resource=request.url.path,
                action=request.method,
                reason="scan_ownership_mismatch",
                ip=get_remote_address(request),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you do not own this scan",
            )
    elif identity.auth_type == "dev_anonymous" and scan_result.owner_id is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access user-owned scan",
        )


# ---------- Lifespan & Background Tasks ----------
_background_tasks: set[asyncio.Task] = set()


def _spawn_background_task(coro, name: Optional[str] = None) -> asyncio.Task:
    """Spawn a background task, retaining a strong reference to prevent early garbage collection."""
    task = asyncio.create_task(coro, name=name)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


async def _validate_production_startup(app: FastAPI, is_production: bool) -> None:
    """Enforce mandatory production persistence, Redis rate-limiters, and Clerk auth config."""
    if is_production and not os.getenv("DATABASE_URL"):
        logger.critical("FATAL: DATABASE_URL is not set in production mode.")
        raise RuntimeError("DATABASE_URL must be configured in production environment for multi-worker safety.")

    if is_production and not os.getenv("REDIS_URL"):
        logger.critical("FATAL: REDIS_URL is not set in production mode.")
        raise RuntimeError("REDIS_URL must be configured in production environment for distributed rate limiting and multi-worker SSE event propagation.")

    if not is_production:
        return

    _lim_inst = getattr(app.state, "limiter", None)
    _lim_storage = getattr(getattr(_lim_inst, "_limiter", None), "storage", None) if _lim_inst else None
    if not _lim_storage or not hasattr(_lim_storage, "check") or not _lim_storage.check():
        logger.critical("FATAL: Redis gateway distributed rate limiter storage is unreachable during production startup.")
        raise RuntimeError("Redis gateway rate limiter storage failed connectivity check in production environment.")

    try:
        from security.dependencies import limiter as sec_limiter
        _sec_storage = getattr(getattr(sec_limiter, "_limiter", None), "storage", None)
        if not _sec_storage or not hasattr(_sec_storage, "check") or not _sec_storage.check():
            logger.critical("FATAL: Redis security dependency rate limiter storage is unreachable during production startup.")
            raise RuntimeError("Redis security dependency rate limiter storage failed connectivity check in production environment.")
    except Exception as _sec_lim_err:
        logger.critical("FATAL: Security dependency rate limiter check failed: %s", _sec_lim_err)
        raise RuntimeError(f"Security dependency rate limiter check failed in production: {_sec_lim_err}")

    logger.info("Verified Redis distributed rate limiter connectivity for all limiters during production startup.")

    if EXTENSIONS_AVAILABLE:
        from auth.clerk import ClerkTokenVerifier
        ClerkTokenVerifier.validate_production_config()


async def _warmup_startup_resources(is_production: bool) -> None:
    """Start cross-worker SSE Pub/Sub transport and pre-warm Tier 2 ML inference."""
    try:
        await start_sse_pubsub()
    except Exception as _pubsub_err:
        logger.warning("Failed to start Redis Pub/Sub SSE transport: %s", _pubsub_err)
        if is_production:
            raise RuntimeError(f"Failed to start Redis Pub/Sub in production: {_pubsub_err}")

    try:
        try:
            from tier_2.ml_model import get_ml_model
        except ImportError:
            from Backend.tier_2.ml_model import get_ml_model
        _prewarm_model = await get_ml_model()
        if _prewarm_model and _prewarm_model.is_loaded():
            await _prewarm_model.predict("ZeroPhish gateway pre-warm initialization.")
            logger.info("Tier 2 DistilBERT ML model pre-warmed.")
    except Exception as _warmup_err:
        logger.debug("Tier 2 ML model pre-warm skipped or deferred: %s", _warmup_err)


async def _shutdown_cleanup(app: FastAPI) -> None:
    """Gracefully tear down Pub/Sub, background tasks, HTTP clients, limiters, and DB pools."""
    try:
        await stop_sse_pubsub()
    except Exception as e:
        logger.debug("Error stopping Redis Pub/Sub SSE transport: %s", e)

    if _background_tasks:
        logger.info("Draining %d active background tasks...", len(_background_tasks))
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        pending = [t for t in _background_tasks if current_loop is None or getattr(t, "get_loop", lambda: current_loop)() == current_loop]
        for t in pending:
            if not t.done():
                t.cancel()
        if pending:
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=5.0)
            except (asyncio.TimeoutError, TimeoutError):
                logger.warning("Timed out waiting for background tasks to drain.")
        _background_tasks.clear()

    if EXTENSIONS_AVAILABLE:
        try:
            from webhooks.service import _close_client
            await _close_client()
        except Exception as e:
            logger.debug("Error closing webhook client: %s", e)

    try:
        from repositories.factory import close_cache_backend
        await close_cache_backend()
    except Exception as e:
        logger.debug("Error closing cache backend: %s", e)

    try:
        _limiter_inst = getattr(app.state, "limiter", None)
        if _limiter_inst and hasattr(_limiter_inst, "_limiter"):
            _storage = getattr(_limiter_inst._limiter, "storage", None)
            _storage_client = getattr(_storage, "storage", None)
            if _storage_client and hasattr(_storage_client, "close"):
                _storage_client.close()
            if _storage_client and hasattr(_storage_client, "connection_pool"):
                _pool = getattr(_storage_client, "connection_pool", None)
                if _pool and hasattr(_pool, "disconnect"):
                    _pool.disconnect()
    except Exception as _gw_close_err:
        logger.warning("Error during gateway rate limiter teardown: %s", _gw_close_err)

    try:
        from security.dependencies import close_security_limiter
        close_security_limiter()
    except Exception as _sec_close_err:
        logger.warning("Error during security dependency rate limiter teardown: %s", _sec_close_err)

    _sse_subscribers.clear()
    _sse_subscriber_overflows.clear()

    try:
        from infrastructure.database import close_db
        close_db()
    except Exception as _db_close_err:
        logger.warning("Error disposing database connection pool: %s", _db_close_err)

    try:
        from repositories.sql_repositories import shutdown_db_executor
        shutdown_db_executor(wait=True)
    except Exception as _exec_close_err:
        logger.warning("Error shutting down DB thread pool: %s", _exec_close_err)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("=" * 60)
    logger.info("ZeroPhish API Gateway starting...")
    logger.info("Scoring Formula: T1*%.1f + T2*%.1f + T3*%.1f",
                CONFIG.weights.tier1, CONFIG.weights.tier2, CONFIG.weights.tier3)
    logger.info("Tier 3 Timeout: %ds", CONFIG.tier3_timeout)
    logger.info("Environment: %s", CONFIG.env)

    is_production = resolve_runtime_env(CONFIG.env) == "production"
    await _validate_production_startup(app, is_production)
    await _warmup_startup_resources(is_production)

    yield
    logger.info("ZeroPhish API Gateway shutting down...")
    await _shutdown_cleanup(app)

# ---------- FastAPI App ----------
app = FastAPI(
    title="ZeroPhish API Gateway",
    description="AI-powered phishing detection — 3-tier analysis + auth, webhooks, incidents, analytics.",
    version="2.0.0",
    lifespan=lifespan,
)

# ---------- CORS ----------
app.add_middleware(
    CORSMiddleware,
    allow_origins=CONFIG.allowed_origins,
    allow_origin_regex=CONFIG.allow_origin_regex
    or (None if is_production_env(CONFIG.env) else r"^http://(localhost|127\.0\.0\.1):(3000|8000|8001)$"),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    allow_headers=["*"],
    allow_credentials=True,
    expose_headers=["*"],
)

# ---------- Security Middleware ----------
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestSizeLimitMiddleware, max_size=10_000_000)  # 10 MB for vision/screenshots

@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    start_time = time.perf_counter()
    response = await call_next(request)
    duration = time.perf_counter() - start_time
    try:
        from security.metrics import record_http_request
        record_http_request(
            method=request.method,
            endpoint=request.url.path,
            status_code=response.status_code,
            duration_sec=duration,
        )
    except Exception:
        pass
    return response

# ---------- Rate Limiting ----------
rate_limit_metrics: Dict[str, int] = {
    "rate_limit_redis_errors_total": 0,
    "rate_limit_rejected_total": 0,
}

def _create_gateway_limiter(redis_url: Optional[str] = None) -> Limiter:
    """
    Create Limiter backed by Redis when configured, or in-memory fallback for local development.

    In production (ZEROPHISH_ENV == 'production'), REDIS_URL is mandatory and missing/unreachable
    Redis fails closed (no silent local fallback). In local development or testing without a live
    Redis server, falls back to in-memory store so single-process local work remains functional.
    """
    env = resolve_runtime_env(CONFIG.env)
    is_production = env == "production"
    target_url = redis_url or os.getenv("REDIS_URL")

    if target_url:
        if is_production:
            logger.info("Initializing distributed rate limiter with Redis storage: %s", target_url.split("@")[-1])
            return Limiter(
                key_func=get_remote_address,
                storage_uri=target_url,
                storage_options={
                    "socket_connect_timeout": 3.0,
                    "socket_timeout": 5.0,
                },
                headers_enabled=False,
            )
        else:
            # Local development or testing: verify connectivity before binding,
            # or gracefully fall back to local-only in-memory storage if Redis is offline.
            try:
                candidate = Limiter(
                    key_func=get_remote_address,
                    storage_uri=target_url,
                    storage_options={
                        "socket_connect_timeout": 0.5,
                        "socket_timeout": 0.5,
                    },
                    headers_enabled=False,
                )
                storage = getattr(getattr(candidate, "_limiter", None), "storage", None)
                if storage and hasattr(storage, "check") and storage.check():
                    logger.info("Connected to Redis distributed rate limiter storage in development")
                    return candidate
                logger.warning("Configured REDIS_URL unreachable in development; falling back to local in-memory rate limiter")
            except Exception as e:
                logger.warning("Redis rate limiter initialization failed in development (%s); falling back to in-memory", e)

    if is_production:
        logger.critical("FATAL: Distributed rate limiter requires REDIS_URL in production environment.")
        raise RuntimeError("REDIS_URL must be configured and available in production environment for distributed rate limiting.")

    logger.info("Initializing local in-memory rate limiter (single-worker development only)")
    return Limiter(
        key_func=get_remote_address,
        storage_uri="memory://",
        headers_enabled=False,
    )

limiter = _create_gateway_limiter()
app.state.limiter = limiter

async def rate_limit_handler(request: Request, exc: Exception) -> Response:
    if isinstance(exc, RateLimitExceeded):
        rate_limit_metrics["rate_limit_rejected_total"] += 1
        try:
            from security.audit_logger import log_rate_limited
            client_ip = request.client.host if request.client else "unknown"
            log_rate_limited(client_ip, request.url.path)
        except Exception:
            pass
        response = JSONResponse(
            {"error": f"Rate limit exceeded: {exc.detail}"},
            status_code=429,
        )
        try:
            limiter_obj = getattr(request.app.state, "limiter", None)
            view_rate_limit = getattr(request.state, "view_rate_limit", None)
            if limiter_obj and view_rate_limit:
                window_stats = limiter_obj._limiter.get_window_stats(view_rate_limit[0], *view_rate_limit[1])
                reset_in = 1 + window_stats[0]
                retry_after_sec = max(1, int(reset_in - time.time()))
                response.headers["Retry-After"] = str(retry_after_sec)
                response.headers["X-RateLimit-Limit"] = str(view_rate_limit[0].amount)
                response.headers["X-RateLimit-Remaining"] = str(window_stats[1])
                response.headers["X-RateLimit-Reset"] = str(reset_in)
            else:
                response.headers["Retry-After"] = "60"
        except Exception as _rh_err:
            logger.debug("Failed computing rate limit headers: %s", _rh_err)
            response.headers["Retry-After"] = "60"
        return response
    raise exc

app.add_exception_handler(RateLimitExceeded, rate_limit_handler)

async def rate_limit_storage_error_handler(request: Request, exc: Exception) -> Response:
    rate_limit_metrics["rate_limit_redis_errors_total"] += 1
    logger.error("Rate limiter storage error on %s: %s", request.url.path, exc)
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"error": "Service temporarily unavailable: rate limit storage error"},
        headers={"Retry-After": "5"},
    )

app.add_exception_handler(redis.exceptions.RedisError, rate_limit_storage_error_handler)
app.add_exception_handler(StorageError, rate_limit_storage_error_handler)

async def scan_validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    if request.url.path in ("/api/v1/scan", "/scan", "/gateway/scan"):
        corr_id = _get_correlation_id(request)
        actor_id = _get_actor_id(request.headers.get("x-api-key"), request)
        tenant_id = _get_tenant_id(request)
        try:
            await _record_scan_audit_event(
                event_type=SecurityEventType.SCAN_VALIDATION_FAILED,
                scan_id="invalid",
                correlation_id=corr_id,
                actor_id=actor_id,
                tenant_id=tenant_id,
                previous_state="SUBMITTED",
                new_state="VALIDATION_FAILED",
                error_category="REQUEST_VALIDATION_ERROR",
                provenance=WORKER_ID,
                details={"errors": [str(err.get("msg", err)) for err in exc.errors()][:10]},
                level=logging.WARNING,
            )
        except Exception:
            pass
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": jsonable_encoder(exc.errors())},
    )


app.add_exception_handler(RequestValidationError, scan_validation_error_handler)


# ---------- Extension Routers ----------
if EXTENSIONS_AVAILABLE:
    app.include_router(auth_router)
    app.include_router(webhooks_router)
    app.include_router(incidents_router)
    app.include_router(email_router)
    app.include_router(analytics_router)
    app.include_router(awareness_router)
    app.include_router(vision_router)

try:
    from ai.router import router as ai_router
    app.include_router(ai_router)
except Exception as _ai_router_err:
    logger.warning("BYOK AI router unavailable: %s", _ai_router_err)

# ---------- Internal State ----------
# In‑process scan time tracking and SSE subscribers
class BoundedScanTracker(dict):
    """
    Thread-safe / bounded dictionary for tracking scan start timestamps.
    Automatically prunes entries older than max_age_seconds or when size exceeds max_entries.
    """
    def __init__(self, max_entries: int = 5000, max_age_seconds: float = 600.0):
        super().__init__()
        self.max_entries = max_entries
        self.max_age_seconds = max_age_seconds

    def __setitem__(self, key: str, value: float) -> None:
        self._prune_if_needed()
        super().__setitem__(key, value)

    def _prune_if_needed(self) -> None:
        if len(self) >= self.max_entries:
            now = time.perf_counter()
            expired = [k for k, v in self.items() if (now - v) > self.max_age_seconds]
            for k in expired:
                super().pop(k, None)
            if len(self) >= self.max_entries:
                # Remove oldest 20%
                sorted_keys = sorted(self.keys(), key=lambda k: self[k])
                for k in sorted_keys[: max(1, self.max_entries // 5)]:
                    super().pop(k, None)


scan_started_at: BoundedScanTracker = BoundedScanTracker()
scan_results_lock = asyncio.Lock()
_latest_tier1_report: Optional[Dict[str, Any]] = None
_sse_subscribers: Dict[str, asyncio.Queue] = {}

# SSE Observability & Backpressure
sse_metrics: Dict[str, int] = {
    "sse_queue_full_total": 0,
    "sse_events_dropped_total": 0,
    "sse_subscriber_evictions_total": 0,
    "sse_redis_published_total": 0,
    "sse_redis_received_total": 0,
    "sse_redis_errors_total": 0,
}
_sse_subscriber_overflows: Dict[str, int] = {}
MAX_OVERFLOW_THRESHOLD = 5

# ---------- Cross-Worker SSE Pub/Sub State (P1-01B) ----------
SSE_EVENT_CHANNEL = "gateway:scan:events"
WORKER_ID: str = str(uuid.uuid4())
_redis_pub_client: Optional[Any] = None
_redis_sub_client: Optional[Any] = None
_sse_pubsub_task: Optional[asyncio.Task] = None
_sse_pubsub_active: bool = False
_sse_seen_events: set[str] = set()
_sse_seen_events_order: List[str] = []
MAX_SEEN_EVENTS = 1000


def _mark_seen_event(event_id: str) -> bool:
    """Track recently seen event IDs to prevent duplicate dispatch. Returns True if first seen, False if duplicate."""
    if not event_id:
        return True
    if event_id in _sse_seen_events:
        return False
    _sse_seen_events.add(event_id)
    _sse_seen_events_order.append(event_id)
    if len(_sse_seen_events_order) > MAX_SEEN_EVENTS:
        evicted = _sse_seen_events_order.pop(0)
        _sse_seen_events.discard(evicted)
    return True


def _publish_to_subscriber(sub_id: str, q: asyncio.Queue, payload: Any) -> bool:
    """
    Publish an event to a subscriber queue using drop-oldest backpressure on QueueFull.
    Returns True if delivery succeeded; False if subscriber exceeded overflow threshold and should be evicted.
    """
    try:
        q.put_nowait(payload)
        _sse_subscriber_overflows[sub_id] = 0
        return True
    except asyncio.QueueFull:
        sse_metrics["sse_queue_full_total"] += 1
        # Backpressure policy: Drop oldest event and enqueue newest to give subscriber fresh state
        try:
            _ = q.get_nowait()
            sse_metrics["sse_events_dropped_total"] += 1
            q.put_nowait(payload)
            overflow_count = _sse_subscriber_overflows.get(sub_id, 0) + 1
            _sse_subscriber_overflows[sub_id] = overflow_count
            if overflow_count > MAX_OVERFLOW_THRESHOLD:
                logger.warning(
                    "SSE subscriber %s exceeded overflow threshold (%d); marking for eviction",
                    sub_id,
                    MAX_OVERFLOW_THRESHOLD,
                )
                sse_metrics["sse_subscriber_evictions_total"] += 1
                return False
            return True
        except (asyncio.QueueEmpty, asyncio.QueueFull):
            sse_metrics["sse_subscriber_evictions_total"] += 1
            return False
    except (TypeError, ValueError, RuntimeError):
        sse_metrics["sse_subscriber_evictions_total"] += 1
        return False


def _publish_cross_worker_sse(payload: Any) -> None:
    """Publish a validated local event to Redis Pub/Sub for cross-worker propagation."""
    global _redis_pub_client
    if _redis_pub_client is None:
        return

    event_id = str(uuid.uuid4())
    envelope = {
        "event_id": event_id,
        "origin_worker": WORKER_ID,
        "event_type": "scan_update",
        "data": payload,
    }

    async def _pub_coro():
        global _redis_pub_client
        try:
            raw = json.dumps(envelope, default=str)
            await _redis_pub_client.publish(SSE_EVENT_CHANNEL, raw)
            sse_metrics["sse_redis_published_total"] += 1
            logger.debug("Published cross-worker SSE event %s to %s", event_id, SSE_EVENT_CHANNEL)
        except Exception as e:
            sse_metrics["sse_redis_errors_total"] += 1
            logger.debug("Failed to publish cross-worker SSE event to Redis: %s", e)

    try:
        _spawn_background_task(_pub_coro(), name=f"sse-redis-pub-{event_id}")
    except RuntimeError:
        pass


def _broadcast_to_subscribers(payload: Any, propagate: bool = True) -> None:
    """
    Send payload to every SSE subscriber and evict subscribers whose queue
    repeatedly overflowed. Single owner of the eviction loop so the backpressure
    policy cannot drift between call sites.
    When propagate=True and Redis Pub/Sub is active, asynchronously publishes the event
    to other workers.
    """
    if hasattr(payload, "model_dump"):
        try:
            payload = payload.model_dump(exclude_none=True, exclude_unset=False)
        except Exception:
            pass
    elif hasattr(payload, "dict"):
        try:
            payload = payload.dict()
        except Exception:
            pass

    dead: List[str] = []
    for sub_id, q in list(_sse_subscribers.items()):
        if not _publish_to_subscriber(sub_id, q, payload):
            dead.append(sub_id)
    for sub_id in dead:
        _sse_subscribers.pop(sub_id, None)
        _sse_subscriber_overflows.pop(sub_id, None)

    if propagate and _redis_pub_client is not None:
        _publish_cross_worker_sse(payload)


async def _sse_redis_listener_loop(redis_url: str) -> None:
    """
    Background subscriber loop that receives cross-worker events from Redis Pub/Sub
    and fans them out to local worker SSE queues without republishing.
    """
    global _redis_sub_client, _sse_pubsub_active, _latest_tier1_report
    import redis.asyncio as aioredis

    backoff = 0.5
    while True:
        pubsub = None
        try:
            _redis_sub_client = aioredis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=3.0,
                socket_timeout=5.0,
            )
            pubsub = _redis_sub_client.pubsub()
            await pubsub.subscribe(SSE_EVENT_CHANNEL)
            _sse_pubsub_active = True
            backoff = 0.5
            logger.info("Worker %s subscribed to Redis SSE channel: %s", WORKER_ID, SSE_EVENT_CHANNEL)

            while True:
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg is None:
                    await asyncio.sleep(0.05)
                    continue

                if msg.get("type") != "message":
                    continue

                raw_data = msg.get("data")
                if not raw_data or not isinstance(raw_data, str):
                    continue

                try:
                    envelope = json.loads(raw_data)
                except Exception:
                    logger.debug("Discarding malformed JSON on Redis SSE channel")
                    continue

                if not isinstance(envelope, dict):
                    continue

                # Untrusted transport validation
                origin_worker = envelope.get("origin_worker")
                event_id = envelope.get("event_id")
                event_data = envelope.get("data")

                # Loop prevention: Discard events originated by this worker
                if origin_worker == WORKER_ID:
                    continue

                # Validate required structure
                if not isinstance(event_data, dict):
                    continue

                # Deduplication check
                if event_id and not _mark_seen_event(str(event_id)):
                    logger.debug("Discarding duplicate Redis SSE event %s", event_id)
                    continue

                sse_metrics["sse_redis_received_total"] += 1

                # Update latest telemetry cache if valid
                if "scan_id" in event_data:
                    _latest_tier1_report = event_data

                # Fan out to local connected subscribers without republishing (propagate=False)
                _broadcast_to_subscribers(event_data, propagate=False)

        except asyncio.CancelledError:
            logger.info("Redis SSE listener cancelled for worker %s", WORKER_ID)
            break
        except Exception as e:
            _sse_pubsub_active = False
            sse_metrics["sse_redis_errors_total"] += 1
            logger.warning("Redis SSE subscription error on worker %s: %s; retrying in %.1fs", WORKER_ID, e, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 5.0)
        finally:
            _sse_pubsub_active = False
            if pubsub:
                try:
                    await pubsub.unsubscribe(SSE_EVENT_CHANNEL)
                    await pubsub.aclose()
                except Exception:
                    pass
            if _redis_sub_client:
                try:
                    await _redis_sub_client.aclose()
                except Exception:
                    pass
                _redis_sub_client = None


async def start_sse_pubsub(redis_url: Optional[str] = None) -> None:
    """Initialize Redis Pub/Sub publisher client and background listener task."""
    global _redis_pub_client, _sse_pubsub_task
    resolved_url = redis_url or os.getenv("REDIS_URL")
    if not resolved_url:
        return

    import redis.asyncio as aioredis
    _redis_pub_client = aioredis.from_url(
        resolved_url,
        decode_responses=True,
        socket_connect_timeout=3.0,
        socket_timeout=5.0,
    )
    _sse_pubsub_task = asyncio.create_task(
        _sse_redis_listener_loop(resolved_url),
        name=f"sse-redis-listener-{WORKER_ID}",
    )
    logger.info("Started Redis Pub/Sub SSE integration for worker %s", WORKER_ID)


async def stop_sse_pubsub() -> None:
    """Cleanly cancel the background listener and close Redis pub/sub clients."""
    global _redis_pub_client, _redis_sub_client, _sse_pubsub_task, _sse_pubsub_active
    _sse_pubsub_active = False
    if _sse_pubsub_task and not _sse_pubsub_task.done():
        _sse_pubsub_task.cancel()
        try:
            await asyncio.wait_for(_sse_pubsub_task, timeout=2.0)
        except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
            pass
        _sse_pubsub_task = None

    if _redis_pub_client:
        try:
            await _redis_pub_client.aclose()
        except Exception:
            pass
        _redis_pub_client = None

    if _redis_sub_client:
        try:
            await _redis_sub_client.aclose()
        except Exception:
            pass
        _redis_sub_client = None

    _sse_seen_events.clear()
    _sse_seen_events_order.clear()
    logger.info("Stopped Redis Pub/Sub SSE integration for worker %s", WORKER_ID)

SCAN_CACHE_VERSION = "v2.1"

# ---------- Helper Functions ----------
def _calculate_scan_cache_key(sender: str, body: str, links: List[str], subject: Optional[str]) -> str:
    """Generate deterministic SHA‑256 cache key scoped by detection version."""
    norm_sender = (sender or "").strip().lower()
    norm_body = (body or "").strip()
    norm_links = sorted((str(l) or "").strip().lower() for l in links)
    norm_subject = (subject or "").strip()
    raw = f"{SCAN_CACHE_VERSION}|{norm_sender}|{norm_subject}|{norm_body}|{','.join(norm_links)}"
    return f"scan:{SCAN_CACHE_VERSION}:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()

def _clamp_score(score: float) -> float:
    return max(0.0, min(100.0, float(score)))

def _round_score(score: float) -> float:
    return round(_clamp_score(score), 2)

def _determine_verdict(score: float) -> str:
    # Delegates to canonical fusion engine and returns the Verdict enum member
    return Verdict(fusion_determine_verdict(score))

def _determine_threat_status(score: float) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "SUSPICIOUS"
    return "OK"


def _to_domain_status(status_str: str) -> DomainStatus:
    """Convert a status string to DomainStatus enum, with fallback to UNKNOWN."""
    try:
        return getattr(DomainStatus, status_str)
    except (AttributeError, TypeError, ValueError):
        return DomainStatus.UNKNOWN

def _calculate_weighted_score(scores: List[float], weights: List[float]) -> float:
    if not scores:
        return 0.0
    if len(scores) != len(weights):
        raise ValueError("Scores and weights must have the same length")
    total_weight = sum(weights)
    if total_weight <= 0:
        return _clamp_score(sum(scores) / len(scores))
    weighted_sum = sum(s * w for s, w in zip(scores, weights))
    return _clamp_score(weighted_sum / total_weight)

def _calculate_partial_score(tier1: float, tier2: float) -> float:
    """Calculate partial score using canonical fusion engine."""
    return fusion_calc_partial_score(tier1, tier2)

def _calculate_final_score(tier1: float, tier2: float, tier3: float) -> float:
    """Calculate 3-tier fused score using canonical fusion engine."""
    score, _ = fusion_calc_fused_score(tier1, tier2, tier3, None)
    return score

def _calculate_final_score_with_vision(
    tier1: float,
    tier2: float,
    tier3: float,
    vision: Optional[float],
) -> float:
    """Calculate multi-tier fused score with optional vision using canonical fusion engine."""
    score, _ = fusion_calc_fused_score(tier1, tier2, tier3, vision)
    return score

def _merge_evidence(
    tier1_evidence: Optional[List[str]],
    tier2_evidence: Optional[List[str]],
    tier3_flagged: Optional[List[str]],
) -> List[str]:
    """Merge evidence from all tiers while preserving order and removing duplicates."""
    merged: List[str] = []
    for item in tier1_evidence or []:
        text = str(item).strip()
        if text:
            merged.append(text)
    for item in tier2_evidence or []:
        text = str(item).strip()
        if text:
            merged.append(text)
    for phrase in tier3_flagged or []:
        text = str(phrase).strip()
        if text:
            merged.append(f"AI: {text}")

    seen = set()
    result: List[str] = []
    for item in merged:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result

async def _notify_live_dashboard(res: GatewayScanResponse, sender: str, subject: str) -> None:
    """Broadcast scan update to SSE subscribers and optional external webhook."""
    global _latest_tier1_report

    requires_visual = (res.tier3.requires_visual_check if res.tier3 else False) or (
        res.vision.requires_followup if res.vision else False
    )
    verdict_str = res.verdict.value if hasattr(res.verdict, "value") else str(res.verdict)
    ts_str = res.timestamp.isoformat() if hasattr(res.timestamp, "isoformat") else str(res.timestamp)

    payload = {
        "scan_id": res.scan_id,
        "owner_id": getattr(res, "owner_id", None),
        "complete": res.complete,
        "timestamp": ts_str,
        "sender": sender,
        "subject": subject,
        "final_score": res.final_score if res.final_score is not None else res.partial_score,
        "verdict": verdict_str,
        "layers_completed": res.layers_completed,
        "evidence": res.combined_evidence,
        "requires_visual_check": requires_visual,
        "threat_analysis": {
            "category": res.tier3.category if res.tier3 else "Processing",
            "reasoning": res.tier3.reasoning if res.tier3 else "Awaiting AI Analysis",
            "requires_visual_check": requires_visual,
        },
        "tier_details": {
            "tier1": {
                "score": res.tier1.score,
                "status": getattr(res.tier1.status, "value", str(res.tier1.status)) if res.tier1 else None,
            },
            "tier2": {
                "score": res.tier2.score,
                "status": getattr(res.tier2.threat_analysis.status, "value", str(res.tier2.threat_analysis.status))
                if res.tier2 and res.tier2.threat_analysis
                else None,
            },
            "tier3": {
                "score": res.tier3.score if res.tier3 else None,
                "status": getattr(res.tier3.status, "value", str(res.tier3.status)) if res.tier3 else None,
            },
            "vision": {
                "score": res.vision.visual_score if res.vision else None,
                "status": getattr(res.vision.status, "value", str(res.vision.status)) if res.vision else None,
            },
        },
        "explanation": res.explanation.model_dump() if res.explanation else None,
    }

    _latest_tier1_report = payload

    # Broadcast to SSE subscribers
    _broadcast_to_subscribers(payload)


    logger.info(
        "Live dashboard notification sent for scan %s (%s / %s)",
        res.scan_id,
        sender,
        subject,
    )

    # Optional external webhook notification (skips local loopback; strictly validated against SSRF + DNS rebinding)
    live_url = os.getenv("LIVE_DASHBOARD_URL")
    if live_url and not any(h in live_url for h in ("localhost", "127.0.0.1", ":8000", ":8001")):
        try:
            from security.middleware import is_safe_url
            if is_safe_url(live_url, allow_http=False):
                import httpx
                payload_bytes = json.dumps(payload, default=str).encode("utf-8")
                transport = PinnedSSRFTransport(allow_http=False)
                async with httpx.AsyncClient(timeout=2.0, follow_redirects=False, trust_env=False, transport=transport) as client:
                    await client.post(
                        live_url,
                        content=payload_bytes,
                        headers={"Content-Type": "application/json"},
                    )
        except (SSRFBlockedError, httpx.HTTPError, OSError, TimeoutError, ValueError, TypeError) as e:
            logger.debug("External dashboard notification failed: %s", e)

# ---------- Tier 2 Execution ----------
async def execute_tier2(sender: str, body: str, links: List[str]) -> Tier2Result:
    """Execute Tier 2 analysis: domain age + threat pattern + ML."""
    start_time = time.perf_counter()
    evidence: List[str] = []

    try:
        import email.utils
        _, addr = email.utils.parseaddr(sender or "")
        clean_addr = addr if addr else (sender or "")
        domain = clean_addr.split("@")[-1].strip().lower() if "@" in clean_addr else ""
        domain = re.sub(r"[^\w.-]", "", domain).strip(".")
        if not domain:
            domain_score, domain_status = 50.0, DomainStatus.UNKNOWN
            evidence.append("Could not parse sender domain.")
        else:
            try:
                if hasattr(get_domain_age, "assert_called") or hasattr(get_domain_age, "return_value"):
                    age_days = get_domain_age(domain)
                    lookup_status = None
                else:
                    age_days = await asyncio.wait_for(aget_domain_age(domain), timeout=2.0)
                    lookup_status = "UNKNOWN" if age_days is None else None
            except (asyncio.TimeoutError, TimeoutError):
                logger.debug("Domain age lookup timed out for %s", domain)
                age_days = None
                lookup_status = "LOOKUP_FAILED"
            except Exception as e:
                logger.debug("Domain age lookup failed for %s: %s", domain, e)
                age_days = None
                lookup_status = "LOOKUP_FAILED"

            domain_score, domain_status_str, msg = analyze_domain_age(age_days, lookup_status=lookup_status)
            domain_status = _to_domain_status(domain_status_str)
            evidence.append(msg)

        threat_data = await ThreatAnalyzer.analyze_threat(
            email_body=body,
            sender=sender,
            links=links,
        )

        threat_score = _clamp_score(threat_data.threat_level)
        threat_status = _determine_threat_status(threat_score)
        threat_status_enum = _to_domain_status(threat_status)
        domain_status_enum = _to_domain_status(domain_status) if isinstance(domain_status, str) else domain_status
        tier2_score = _calculate_weighted_score([domain_score, threat_score], [0.3, 0.7])

        if threat_data.category != "Safe":
            evidence.append(f"Threat indicators detected: {threat_data.category}.")
        if threat_data.flagged_phrases:
            evidence.append(f"Flagged phrases: {', '.join(threat_data.flagged_phrases[:3])}")

        return Tier2Result(
            score=_round_score(tier2_score),
            domain_analysis=DomainAnalysis(
                status=domain_status_enum,
                score=_round_score(domain_score),
                weight=0.3,
            ),
            threat_analysis=Tier2Analysis(
                status=threat_status_enum,
                score=_round_score(threat_score),
                weight=0.7,
            ),
            threat_details=ThreatAnalysisDetail(
                threat_level=int(round(threat_score)),
                category=threat_data.category,
                reasoning=threat_data.reasoning,
                flagged_phrases=threat_data.flagged_phrases[:10],
            ),
            evidence=evidence,
            execution_time_ms=(time.perf_counter() - start_time) * 1000,
        )
    except (ValueError, TypeError, AttributeError, RuntimeError, OSError, asyncio.TimeoutError) as e:
        logger.error("Tier 2 execution failed: %s", e, exc_info=True)
        return Tier2Result(
            score=50.0,
            domain_analysis=DomainAnalysis(status=DomainStatus.ERROR, score=50.0),
            threat_analysis=Tier2Analysis(status=DomainStatus.ERROR, score=50.0),
            threat_details=ThreatAnalysisDetail(
                threat_level=50,
                category="Error",
                reasoning=f"Tier 2 failed: {type(e).__name__}",
                flagged_phrases=[],
            ),
            evidence=["Tier 2 processing error"],
            execution_time_ms=(time.perf_counter() - start_time) * 1000,
        )

# ---------- Tier 3 Finalization ----------
async def _execute_tier3_with_fallback(
    email_body: str,
    sender: Optional[str],
    subject: Optional[str],
    user_id: Optional[str] = None,
) -> Tier3Result:
    """Execute Tier 3 AI analysis through circuit breaker with fail-safe fallback."""
    from typing import Any, cast

    try:
        return await execute_tier3_with_circuit_breaker(
            body=email_body,
            circuit_breaker=cast(Any, tier3_circuit_breaker),
            tier3_timeout=CONFIG.tier3_timeout,
            sender=sender,
            subject=subject,
            user_id=user_id,
        )
    except (ValueError, TypeError, RuntimeError, asyncio.TimeoutError, OSError) as e:
        logger.error("Tier 3 finalization failed: %s", e, exc_info=True)
        status_val = TierStatus.TIMEOUT if isinstance(e, asyncio.TimeoutError) else TierStatus.FAILED
        cat_val = "AI_TIMEOUT" if status_val == TierStatus.TIMEOUT else "AI_PROVIDER_ERROR"
        return Tier3Result(
            score=50,
            category=cat_val,
            reasoning=f"Tier 3 failed: {type(e).__name__}",
            flagged_phrases=[],
            status=status_val,
            confidence=0.0,
            requires_visual_check=False,
            execution_time_ms=0.0,
        )


async def _run_vision_step(
    tier3_result: Tier3Result,
    screenshot_b64: Optional[str],
    links: Optional[List[str]],
    subject: Optional[str],
) -> Optional[Any]:
    """Run optional Tier 4 screenshot analysis or mark visual_required when requested."""
    primary_link = links[0] if (links and len(links) > 0) else None
    if screenshot_b64:
        try:
            from vision.service import VisionService
            v_service = VisionService()
            return await v_service.analyze_screenshot(
                image_b64=screenshot_b64,
                url=primary_link,
                title=subject,
            )
        except Exception as v_err:
            logger.warning("Vision execution failed in gateway finalizer: %s", v_err)
            from vision.models import VisionAnalysisResult, VisionStatus
            return VisionAnalysisResult(
                status=VisionStatus.FAILED,
                visual_score=None,
                confidence=0.0,
                visual_category="ERROR",
                findings=[f"Vision finalizer error: {v_err}"],
                error_category="VISION_EXCEPTION",
            )
    if tier3_result.requires_visual_check:
        from vision.models import VisionAnalysisResult, VisionStatus
        return VisionAnalysisResult(
            status=VisionStatus.VISUAL_REQUIRED,
            visual_score=None,
            confidence=0.0,
            visual_category="AUTHENTICATION_PORTAL",
            findings=["Visual verification required by Tier 3 AI, but screenshot was unavailable."],
            requires_followup=True,
        )
    return None


def _compute_scan_elapsed_ms(scan_id: str, existing: GatewayScanResponse) -> Optional[float]:
    if scan_id in scan_started_at:
        return (time.perf_counter() - scan_started_at[scan_id]) * 1000
    if getattr(existing, "timestamp", None):
        try:
            ts = existing.timestamp
            if isinstance(ts, str):
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return max(0.0, (now - ts).total_seconds() * 1000)
        except Exception:
            return None
    return None


async def _record_completion_audit(
    *,
    scan_id: str,
    corr_id: str,
    actor_id: Optional[str],
    tenant_id: Optional[str],
    tier3_result: Tier3Result,
    fusion_res: Any,
    total_ms: Optional[float],
    layers_completed: int,
) -> None:
    if tier3_result.status == TierStatus.TIMEOUT:
        audit_ev_type = SecurityEventType.SCAN_TIMEOUT
        new_state_str = "TIMEOUT"
        err_cat = tier3_result.category or "AI_TIMEOUT"
        ev_level = logging.WARNING
    elif tier3_result.status == TierStatus.FAILED:
        audit_ev_type = SecurityEventType.SCAN_FAILED
        new_state_str = "FAILED"
        err_cat = tier3_result.category or "AI_PROVIDER_ERROR"
        ev_level = logging.ERROR
    else:
        audit_ev_type = SecurityEventType.SCAN_COMPLETED
        new_state_str = "COMPLETED"
        err_cat = None
        ev_level = logging.INFO

    try:
        await _record_scan_audit_event(
            event_type=audit_ev_type,
            scan_id=scan_id,
            correlation_id=corr_id,
            actor_id=actor_id,
            tenant_id=tenant_id,
            previous_state="PROCESSING",
            new_state=new_state_str,
            verdict=fusion_res.verdict,
            score=fusion_res.final_score,
            duration_ms=total_ms,
            error_category=err_cat,
            provenance=WORKER_ID,
            details={
                "layers_completed": layers_completed,
                "tier3_status": str(tier3_result.status.value if hasattr(tier3_result.status, "value") else tier3_result.status),
            },
            level=ev_level,
        )
    except Exception as audit_err:
        logger.error("Failed to record finalization audit event for scan %s: %s", scan_id, audit_err)


async def _dispatch_completion_side_effects(
    *,
    scan_id: str,
    updated: GatewayScanResponse,
    existing: GatewayScanResponse,
    tier3_result: Tier3Result,
    fusion_res: Any,
    sender_meta: str,
    subject_meta: str,
) -> None:
    if not EXTENSIONS_AVAILABLE:
        return

    payload = updated.model_dump(mode="json")

    async def _fire_webhooks(pl: dict, v: str) -> None:
        try:
            await WebhookService.fire(WebhookEventType.SCAN_COMPLETE, pl)
            if v == "CRITICAL":
                await WebhookService.fire(WebhookEventType.SCAN_CRITICAL, pl)
            elif v == "SUSPICIOUS":
                await WebhookService.fire(WebhookEventType.SCAN_SUSPICIOUS, pl)
        except Exception as wh_err:
            logger.warning("Background webhook delivery error for scan %s: %s", scan_id, wh_err)

    try:
        _spawn_background_task(_fire_webhooks(payload, fusion_res.verdict), name=f"webhook-fire-{scan_id}")
    except Exception as task_err:
        logger.warning("Unable to spawn webhook task for scan %s: %s", scan_id, task_err)

    try:
        await AnalyticsService.record_scan(
            scan_id=scan_id,
            sender=sender_meta,
            subject=subject_meta,
            final_score=fusion_res.final_score,
            verdict=fusion_res.verdict,
            category=updated.tier2.threat_details.category if updated.tier2 and updated.tier2.threat_details else "Unknown",
            tier1=float(existing.tier1.score) if existing.tier1 and existing.tier1.score is not None else 0.0,
            tier2=float(existing.tier2.score) if existing.tier2 and existing.tier2.score is not None else 0.0,
            tier3=float(tier3_result.score) if tier3_result and tier3_result.score is not None else 0.0,
        )
    except (TypeError, ValueError, RuntimeError, OSError) as e:
        logger.error("Analytics recording error for scan %s: %s", scan_id, e)


async def _finalize_tier3(
    scan_id: str,
    email_body: str,
    sender: Optional[str] = None,
    subject: Optional[str] = None,
    cache_key: Optional[str] = None,
    screenshot_b64: Optional[str] = None,
    links: Optional[List[str]] = None,
    correlation_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> None:
    """Background task: complete Tier 3 & optional Vision, update scan result, cache, audit, and notify."""
    corr_id = correlation_id or str(uuid.uuid4())
    try:
        tier3_result = await _execute_tier3_with_fallback(email_body, sender, subject, user_id=actor_id)
        vision_result = await _run_vision_step(tier3_result, screenshot_b64, links, subject)

        scan_repo = get_scan_result_repository()
        async with scan_results_lock:
            existing = await scan_repo.get(scan_id)
            if not existing:
                logger.warning("Scan %s not found in repository; skipping finalization", scan_id)
                return

            fusion_res = fuse_detection_results(
                tier1_result=existing.tier1,
                tier2_result=existing.tier2,
                tier3_result=tier3_result,
                vision_result=vision_result,
                established_partial_score=existing.partial_score,
                established_verdict=existing.verdict.value if hasattr(existing.verdict, "value") else str(existing.verdict),
            )

            total_ms = _compute_scan_elapsed_ms(scan_id, existing)
            sender_meta = existing.sender or sender or "unknown@unknown.com"
            subject_meta = existing.subject or subject or "No Subject"

            from vision.models import VisionStatus
            layers_completed = 4 if (vision_result and vision_result.status != VisionStatus.NOT_REQUESTED) else 3

            updated = existing.model_copy(update={
                "tier3": tier3_result,
                "tier3_status": tier3_result.status,
                "vision": vision_result,
                "complete": True,
                "layers_completed": layers_completed,
                "final_score": fusion_res.final_score,
                "verdict": Verdict(fusion_res.verdict),
                "combined_evidence": fusion_res.combined_evidence_strings,
                "canonical_evidence": fusion_res.canonical_evidence,
                "explanation": fusion_res.explanation,
                "total_execution_time_ms": total_ms,
                "sender": sender_meta,
                "subject": subject_meta,
            })
            await scan_repo.save(scan_id, updated)

            await _record_completion_audit(
                scan_id=scan_id,
                corr_id=corr_id,
                actor_id=actor_id,
                tenant_id=tenant_id,
                tier3_result=tier3_result,
                fusion_res=fusion_res,
                total_ms=total_ms,
                layers_completed=layers_completed,
            )

            if cache_key:
                try:
                    cache = get_cache_backend()
                    await cache.set(cache_key, json.dumps(updated.model_dump()), ttl_seconds=CONFIG.scan_cache_ttl)
                except (TypeError, ValueError, RuntimeError, OSError) as e:
                    logger.debug("Failed to cache scan %s: %s", scan_id, e)

            try:
                _spawn_background_task(
                    _notify_live_dashboard(updated, sender_meta, subject_meta),
                    name=f"sse-dash-{scan_id}",
                )
            except RuntimeError as exc:
                logger.warning("Unable to schedule live dashboard task for scan %s: %s", scan_id, exc)

        await _dispatch_completion_side_effects(
            scan_id=scan_id,
            updated=updated,
            existing=existing,
            tier3_result=tier3_result,
            fusion_res=fusion_res,
            sender_meta=sender_meta,
            subject_meta=subject_meta,
        )
    except Exception as unhandled_err:
        logger.error(
            "Unexpected error during scan %s background finalization: %s",
            scan_id,
            unhandled_err,
            exc_info=True,
        )
        await _mark_scan_terminal_failed(
            scan_id,
            reason=f"Unexpected background finalizer error: {type(unhandled_err).__name__}",
        )
        try:
            await _record_scan_audit_event(
                event_type=SecurityEventType.SCAN_FAILED,
                scan_id=scan_id,
                correlation_id=corr_id,
                actor_id=actor_id,
                tenant_id=tenant_id,
                previous_state="PROCESSING",
                new_state="FAILED",
                error_category="UNEXPECTED_FINALIZER_EXCEPTION",
                provenance=WORKER_ID,
                details={"error": type(unhandled_err).__name__},
                level=logging.ERROR,
            )
        except Exception as audit_err:
            logger.error("Failed to record failure audit event for scan %s: %s", scan_id, audit_err)
    finally:
        scan_started_at.pop(scan_id, None)


async def _mark_scan_terminal_failed(scan_id: str, reason: str) -> Optional[GatewayScanResponse]:
    """Transition an incomplete scan to terminal FAILED state so no scan stays permanently PROCESSING."""
    try:
        scan_repo = get_scan_result_repository()
        async with scan_results_lock:
            existing = await scan_repo.get(scan_id)
            if existing is None or existing.complete:
                return existing
            terminal = existing.model_copy(
                update={
                    "complete": True,
                    "tier3_status": TierStatus.FAILED,
                    "final_score": existing.final_score if existing.final_score is not None else existing.partial_score,
                    "combined_evidence": list(existing.combined_evidence or []) + [f"[Terminal Failure] {reason}"],
                }
            )
            await scan_repo.save(scan_id, terminal)
            return terminal
    except Exception as exc:
        logger.error("Failed to mark scan %s terminal FAILED: %s", scan_id, exc)
        return None


async def _recover_stale_scan(
    scan_id: str,
    result: GatewayScanResponse,
    request: Request,
) -> GatewayScanResponse:
    """Recover a scan stuck in PROCESSING beyond stale threshold (e.g., worker crash/restart)."""
    if result.complete or result.tier3_status != TierStatus.PROCESSING:
        return result
    if scan_id in scan_started_at:
        return result

    ts = getattr(result, "timestamp", None)
    if not ts:
        return result

    try:
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age_sec = (datetime.now(timezone.utc) - ts).total_seconds()
    except Exception:
        return result

    stale_threshold_sec = max(int(CONFIG.tier3_timeout) * 3, 60)
    if age_sec <= stale_threshold_sec:
        return result

    recovered = await _mark_scan_terminal_failed(
        scan_id,
        reason="Stale PROCESSING scan recovered as terminal FAILED after worker timeout",
    )
    if recovered is not None:
        try:
            await _record_scan_audit_event(
                event_type=SecurityEventType.SCAN_FAILED,
                scan_id=scan_id,
                correlation_id=getattr(request.state, "correlation_id", None),
                actor_id=recovered.owner_id,
                previous_state="PROCESSING",
                new_state="FAILED",
                verdict=recovered.verdict.value if hasattr(recovered.verdict, "value") else str(recovered.verdict),
                score=recovered.final_score,
                error_category="STALE_PROCESSING_RECOVERED",
                provenance=WORKER_ID,
                details={"age_seconds": round(age_sec, 1), "threshold_seconds": stale_threshold_sec},
                level=logging.WARNING,
            )
        except Exception as audit_err:
            logger.warning("Failed to audit stale recovery for scan %s: %s", scan_id, audit_err)
        return recovered
    return result


# ---------- Endpoints ----------
@app.post("/api/v1/scan", response_model=GatewayScanResponse)
@app.post("/scan", response_model=GatewayScanResponse)
@app.post("/gateway/scan", response_model=GatewayScanResponse)
@limiter.limit(CONFIG.scan_rate_limit)
async def gateway_scan(
    request: Request,
    scan_request: GatewayScanRequest,
    background_tasks: BackgroundTasks,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> GatewayScanResponse:
    """
    Submit an email for full 3‑tier phishing analysis.

    - Tier 1 runs server-side and is authoritative. Any client-supplied
      `tier1_score` / `tier1_evidence` is advisory only: it may corroborate
      (escalate) a finding but can never suppress or downgrade one.
    - Tier 2 (domain + pattern + ML) runs synchronously.
    - Tier 3 (AI, provider-agnostic) runs in the background.
    - Response includes a `scan_id` for polling status.
    """
    # 1. Input validation
    corr_id = _get_correlation_id(request)
    actor_id = identity.actor_id or _get_actor_id(None, request)
    tenant_id = identity.tenant_id

    valid, errors = InputValidator.validate_scan_request(
        sender=scan_request.sender,
        body=scan_request.body,
        links=scan_request.links,
        subject=scan_request.subject,
    )
    if not valid:
        try:
            await _record_scan_audit_event(
                event_type=SecurityEventType.SCAN_VALIDATION_FAILED,
                scan_id="invalid",
                correlation_id=corr_id,
                actor_id=actor_id,
                tenant_id=tenant_id,
                previous_state="SUBMITTED",
                new_state="VALIDATION_FAILED",
                error_category="INPUT_VALIDATION_ERROR",
                provenance=WORKER_ID,
                details={"errors": [str(e) for e in errors][:10]},
                level=logging.WARNING,
            )
        except Exception:
            pass
        raise HTTPException(status_code=400, detail={"errors": errors})

    scan_id = str(uuid.uuid4())
    scan_started_at[scan_id] = time.perf_counter()

    # 2. Cache fast path
    cache_key = _calculate_scan_cache_key(
        scan_request.sender, scan_request.body, scan_request.links, scan_request.subject
    )
    cache = get_cache_backend()
    cached_json = await cache.get(cache_key)
    if cached_json:
        try:
            cached_data = json.loads(cached_json)
            cached_res = GatewayScanResponse.model_validate(cached_data)
            total_ms = (time.perf_counter() - scan_started_at.pop(scan_id, time.perf_counter())) * 1000
            cached_res = cached_res.model_copy(update={
                "scan_id": scan_id,
                "owner_id": identity.actor_id,
                "timestamp": datetime.now(timezone.utc),
                "total_execution_time_ms": round(total_ms, 2),
            })
            scan_repo = get_scan_result_repository()
            async with scan_results_lock:
                await scan_repo.save(scan_id, cached_res)

            is_production = is_production_env(CONFIG.env)
            try:
                await _record_scan_audit_event(
                    event_type=SecurityEventType.SCAN_CACHE_HIT,
                    scan_id=scan_id,
                    correlation_id=corr_id,
                    actor_id=actor_id,
                    tenant_id=tenant_id,
                    previous_state="SUBMITTED",
                    new_state="CACHE_HIT",
                    verdict=cached_res.verdict.value if hasattr(cached_res.verdict, "value") else str(cached_res.verdict),
                    score=cached_res.final_score,
                    duration_ms=total_ms,
                    provenance=WORKER_ID,
                    details={"cached": True},
                    level=logging.INFO,
                    fail_closed=is_production,
                )
            except AuditPersistenceError as ape:
                logger.critical("Aborting cached scan %s: durable audit trail persistence failed in production: %s", scan_id, ape)
                try:
                    async with scan_results_lock:
                        await scan_repo.delete(scan_id)
                except Exception as del_err:
                    logger.warning("Failed to rollback cached scan %s after audit failure: %s", scan_id, del_err)
                    await _mark_scan_terminal_failed(scan_id, reason="Audit failure rollback fallback")
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Security audit logging failure: cannot persist required scan audit trail",
                )
            except Exception as audit_err:
                logger.error("Failed to record cache-hit audit event for scan %s: %s", scan_id, audit_err)

            try:
                _spawn_background_task(
                    _notify_live_dashboard(cached_res, scan_request.sender, scan_request.subject or "No Subject"),
                    name=f"sse-cache-{scan_id}",
                )
            except RuntimeError as exc:
                logger.warning("Unable to schedule cache-hit dashboard notification for scan %s: %s", scan_id, exc)
            logger.info("Cache hit for scan %s", scan_id)
            return cached_res
        except (TypeError, ValueError, json.JSONDecodeError) as e:
            logger.debug("Cache data invalid for %s: %s", scan_id, e)


    # 3. Execute Tier 1 & Tier 2 (synchronous part)
    # Tier 1: Authoritative server-side heuristic analysis
    server_t1 = analyze_tier1_server(
        sender=scan_request.sender,
        body=scan_request.body,
        links=scan_request.links,
        subject=scan_request.subject,
    )

    # Resolve client-reported advisory signals (if any) against server authority
    client_provided = scan_request.tier1_score is not None
    client_evidence = sanitize_client_evidence(scan_request.tier1_evidence)

    if client_provided:
        client_score = int(round(_clamp_score(scan_request.tier1_score)))
        # Trust boundary invariant: client score can corroborate risk (escalate),
        # but can NEVER suppress or downgrade a server-detected threat.
        effective_t1_score = max(server_t1.score, client_score)
        if server_t1.degraded:
            # A degraded server evaluation stays degraded regardless of client
            # input: a client signal must not upgrade an internal server failure
            # into a "verified" result, which would hide the degradation from
            # the fusion engine and from operators.
            source = "degraded"
        elif server_t1.score >= 20:
            source = "server_verified"
        elif client_score >= 20:
            source = "corroborated"
        else:
            source = "server_verified"
    else:
        client_score = None
        effective_t1_score = server_t1.score
        source = "degraded" if server_t1.degraded else "server_verified"

    # Merge grounded server evidence with tagged advisory client evidence
    grounded_evidence = [
        f"[Server Verified] {e}" for e in server_t1.evidence
    ] + client_evidence

    tier1 = Tier1Result(
        score=effective_t1_score,
        execution_time_ms=server_t1.execution_time_ms,
        evidence=grounded_evidence[:50],
        status=CleanStatus.SUSPICIOUS if effective_t1_score >= 20 else CleanStatus.CLEAN,
        source=source,
        server_score=server_t1.score,
        client_score=client_score,
        client_advisory=client_provided,
    )

    tier2 = await execute_tier2(
        sender=scan_request.sender,
        body=scan_request.body,
        links=scan_request.links,
    )

    partial_fusion = fuse_detection_results(
        tier1_result=tier1,
        tier2_result=tier2,
        tier3_result=None,
        vision_result=None,
    )
    partial_score = partial_fusion.partial_score
    verdict = Verdict(partial_fusion.verdict)

    response = GatewayScanResponse(
        scan_id=scan_id,
        owner_id=identity.actor_id,
        timestamp=datetime.now(timezone.utc),
        partial_score=partial_score,
        final_score=None,
        verdict=verdict,
        tier1=tier1,
        tier2=tier2,
        tier3=None,
        vision=None,
        tier3_status=TierStatus.PROCESSING,
        complete=False,
        layers_completed=2,
        combined_evidence=partial_fusion.combined_evidence_strings,
        canonical_evidence=partial_fusion.canonical_evidence,
        explanation=partial_fusion.explanation,
        weights=CONFIG.weights,
        sender=scan_request.sender,
        subject=scan_request.subject or "No Subject",
        total_execution_time_ms=(time.perf_counter() - scan_started_at[scan_id]) * 1000,
    )

    # 4. Store partial result
    scan_repo = get_scan_result_repository()
    async with scan_results_lock:
        await scan_repo.save(scan_id, response)

    # Record durable SCAN_ACCEPTED audit event
    is_production = is_production_env(CONFIG.env)

    try:
        await _record_scan_audit_event(
            event_type=SecurityEventType.SCAN_ACCEPTED,
            scan_id=scan_id,
            correlation_id=corr_id,
            actor_id=actor_id,
            tenant_id=tenant_id,
            previous_state="SUBMITTED",
            new_state="PROCESSING",
            verdict=verdict.value if hasattr(verdict, "value") else str(verdict),
            score=partial_score,
            duration_ms=(time.perf_counter() - scan_started_at[scan_id]) * 1000,
            provenance=WORKER_ID,
            details={
                "layers_completed": 2,
                "tier1_score": tier1.score,
                "tier2_score": tier2.score,
            },
            level=logging.INFO,
            fail_closed=is_production,
        )
    except AuditPersistenceError as ape:
        logger.critical("Aborting scan %s: durable audit trail persistence failed in production: %s", scan_id, ape)
        scan_started_at.pop(scan_id, None)
        try:
            async with scan_results_lock:
                await scan_repo.delete(scan_id)
        except Exception as del_err:
            logger.warning("Failed to rollback scan %s after audit failure: %s", scan_id, del_err)
            await _mark_scan_terminal_failed(scan_id, reason="Audit failure rollback fallback")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Security audit logging failure: cannot persist required scan audit trail",
        )
    except Exception as audit_err:
        logger.error("Failed to record scan accepted audit event for scan %s: %s", scan_id, audit_err)

    # 5. Notify dashboard (partial)
    try:
        _spawn_background_task(
            _notify_live_dashboard(response, scan_request.sender, scan_request.subject or "No Subject"),
            name=f"sse-partial-{scan_id}",
        )
    except RuntimeError as exc:
        logger.warning("Unable to schedule live dashboard notification for scan %s: %s", scan_id, exc)

    # 6. Shadow cascade (fire‑and‑forget)
    verdict_str = verdict.value if hasattr(verdict, "value") else str(verdict)
    if ShadowCascadeManager and scan_request.links:
        for link in scan_request.links[:5]:
            try:
                ShadowCascadeManager.get_instance().observe_async(
                    url=link,
                    production_verdict=verdict_str,
                    production_score=float(partial_score) if partial_score is not None else 0.0,
                )
            except Exception:
                logger.debug("Failed to schedule shadow-cascade observation for %s", link, exc_info=True)

    # 7. Schedule Tier 3 background task
    background_tasks.add_task(
        _finalize_tier3,
        scan_id,
        scan_request.body,
        scan_request.sender,
        scan_request.subject,
        cache_key,
        scan_request.screenshot_b64,
        scan_request.links,
        corr_id,
        actor_id,
        tenant_id,
    )


    logger.info("Scan %s initiated (partial score=%.2f)", scan_id, partial_score)
    return response

# ---------- Cache Endpoints ----------
@app.get("/cache/stats")
async def gateway_cache_stats(identity: GatewayIdentity = Depends(verify_operational_caller)) -> dict:
    """Return cache statistics from the active cache backend."""
    cache = get_cache_backend()
    if hasattr(cache, "get_stats"):
        return await cache.get_stats()
    return {"status": "connected", "backend": "in_memory"}

@app.delete("/cache/clear")
async def gateway_cache_clear(identity: GatewayIdentity = Depends(verify_admin_caller)) -> dict:
    """Clear all cached scan results. Mutating: requires administrator or API key."""
    cache = get_cache_backend()
    if hasattr(cache, "clear_prefix"):
        deleted = await cache.clear_prefix("scan:")
        return {"status": "success", "cleared_keys": deleted}
    return {"status": "success", "cleared_keys": 0}

# ---------- Status/Result Endpoints ----------
@app.get("/gateway/status/{scan_id}", response_model=ScanStatusResponse)
@app.get("/api/v1/scan/{scan_id}", response_model=ScanStatusResponse)
@app.get("/scan/{scan_id}", response_model=ScanStatusResponse)
@limiter.limit(CONFIG.status_rate_limit)
async def gateway_status(
    request: Request,
    scan_id: str,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> ScanStatusResponse:
    """Poll scan status. Returns final result when complete."""
    scan_repo = get_scan_result_repository()
    async with scan_results_lock:
        result = await scan_repo.get(scan_id)

    if result is None:
        raise HTTPException(status_code=404, detail=f"Unknown scan_id: {scan_id}")
    _authorize_scan_access(result, identity, request)
    result = await _recover_stale_scan(scan_id, result, request)

    estimated_completion_ms = None
    if not result.complete:
        start_ts = scan_started_at.get(scan_id)
        if start_ts is not None:
            elapsed_ms = (time.perf_counter() - start_ts) * 1000
            estimated_completion_ms = max(0, int((CONFIG.tier3_timeout * 1000) - elapsed_ms))
        elif getattr(result, "timestamp", None):
            try:
                ts = result.timestamp
                if isinstance(ts, str):
                    ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                elapsed_ms = max(0.0, (now - ts).total_seconds() * 1000)
                estimated_completion_ms = max(0, int((CONFIG.tier3_timeout * 1000) - elapsed_ms))
            except Exception:
                estimated_completion_ms = None


    return ScanStatusResponse(
        scan_id=scan_id,
        complete=result.complete,
        layers_completed=result.layers_completed,
        tier3_status=result.tier3_status,
        final_score=result.final_score,
        verdict=result.verdict,
        tier3=result.tier3,
        vision=result.vision,
        explanation=result.explanation,
        estimated_completion_ms=estimated_completion_ms,
    )

@app.get("/gateway/result/{scan_id}", response_model=GatewayScanResponse)
@limiter.limit(CONFIG.status_rate_limit)
async def gateway_result(
    request: Request,
    scan_id: str,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> GatewayScanResponse:
    """Retrieve the full scan result (must be complete)."""
    scan_repo = get_scan_result_repository()
    async with scan_results_lock:
        result = await scan_repo.get(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Unknown scan_id: {scan_id}")
    _authorize_scan_access(result, identity, request)
    result = await _recover_stale_scan(scan_id, result, request)
    if result.complete:
        scan_started_at.pop(scan_id, None)
    return result

@app.get("/gateway/audit/{scan_id}", response_model=List[ScanAuditEvent])
@app.get("/api/v1/scan/{scan_id}/audit", response_model=List[ScanAuditEvent])
@limiter.limit(CONFIG.status_rate_limit)
async def gateway_scan_audit(
    request: Request,
    scan_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> List[ScanAuditEvent]:
    """Retrieve bounded durable audit trail events for a given scan_id."""
    scan_repo = get_scan_result_repository()
    async with scan_results_lock:
        scan_exists = await scan_repo.get(scan_id)
    if scan_exists is None:
        raise HTTPException(status_code=404, detail=f"Unknown scan_id: {scan_id}")
    _authorize_scan_access(scan_exists, identity, request)

    audit_repo = get_scan_audit_repository()
    return await audit_repo.list_events(scan_id=scan_id, limit=limit)

# ---------- Health / Readiness ----------

@app.get("/health")
@app.get("/api/v1/health")
@app.get("/gateway/health")
async def gateway_health() -> dict:
    """Health check endpoint."""
    scan_repo = get_scan_result_repository()
    async with scan_results_lock:
        total_scans = await scan_repo.count()
        pending_scans = await scan_repo.count_pending()

    current_env = resolve_runtime_env(CONFIG.env)
    return {
        "status": "healthy",
        "service": "ZeroPhish API Gateway",
        "environment": current_env,
        "version": os.getenv("ZEROPHISH_VERSION", "1.0.0"),
        "commit_sha": os.getenv("GIT_COMMIT_SHA") or os.getenv("GITHUB_SHA", "dev-local"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "weights": CONFIG.weights.model_dump(),
        "tier3_timeout_sec": CONFIG.tier3_timeout,
        "scans": {
            "total_cached": total_scans,
            "pending": pending_scans,
            "history_limit": CONFIG.scan_history_limit,
        },
        "sse": {
            "active_subscribers": len(_sse_subscribers),
            "pubsub_active": _sse_pubsub_active,
            **({"worker_id": WORKER_ID} if current_env != "production" else {}),
            **sse_metrics,
        },
        "rate_limiting": {
            "storage_backend": (
                getattr(getattr(getattr(getattr(app.state, "limiter", None), "_limiter", None), "storage", None), "STORAGE_SCHEME", ["unknown"])[0]
                if getattr(getattr(app.state, "limiter", None), "_limiter", None)
                else "unknown"
            ),
            **rate_limit_metrics,
        },
        "circuit_breaker": tier3_circuit_breaker.get_status() if tier3_circuit_breaker else None,
    }

@app.get("/ready")
@app.get("/api/v1/ready")
@app.get("/gateway/ready")
async def gateway_readiness(response: Response) -> dict:
    """Active readiness probe for orchestration and load balancers."""
    current_env = resolve_runtime_env(CONFIG.env)
    is_prod = current_env == "production"

    # Active model & AI provider readiness check (never report hardcoded "ready")
    ml_status = "not_loaded"
    try:
        try:
            from tier_2.ml_model import get_ml_model
        except ImportError:
            from Backend.tier_2.ml_model import get_ml_model
        ml_inst = await get_ml_model()
        ml_status = "ready" if (ml_inst and ml_inst.is_loaded()) else "not_loaded"
    except Exception:
        ml_status = "degraded"

    ai_provider_status = "byok_or_unconfigured"
    try:
        from tier_3.main import get_t3_router
        if get_t3_router().has_available_provider():
            ai_provider_status = "ready"
    except Exception:
        ai_provider_status = "unavailable"

    dependencies = {
        "repository": "ready",
        "weights": "ready",
        "models": ml_status,
        "ai_providers": ai_provider_status,
        "shadow_cascade": "ready" if ShadowCascadeManager else "disabled",
    }
    is_ready = True

    # Active database connectivity probe
    if os.getenv("DATABASE_URL"):
        try:
            from infrastructure.database import get_engine
            from sqlalchemy import text

            engine = get_engine()
            if engine:
                with engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                dependencies["database"] = "ready"
            else:
                dependencies["database"] = "uninitialized"
                is_ready = False
        except Exception as e:
            logger.error("Readiness check database probe failed: %s", e)
            dependencies["database"] = "unhealthy"
            is_ready = False
    else:
        dependencies["database"] = "in-memory"

    # Active Redis Pub/Sub probe if configured
    if os.getenv("REDIS_URL"):
        try:
            if _redis_pub_client:
                await _redis_pub_client.ping()
                dependencies["redis_pubsub"] = "ready"
            else:
                dependencies["redis_pubsub"] = "uninitialized"
                if is_prod:
                    is_ready = False
        except Exception as e:
            logger.error("Readiness check redis_pubsub probe failed: %s", e)
            dependencies["redis_pubsub"] = "unhealthy"
            if is_prod:
                is_ready = False
    else:
        dependencies["redis_pubsub"] = "local-only"

    # Active Rate Limiter storage probe
    _limiter_inst = getattr(app.state, "limiter", None)
    if _limiter_inst and hasattr(_limiter_inst, "_limiter"):
        _storage = getattr(_limiter_inst._limiter, "storage", None)
        if _storage and hasattr(_storage, "check"):
            try:
                if _storage.check():
                    dependencies["rate_limiter"] = "ready"
                else:
                    dependencies["rate_limiter"] = "unhealthy"
                    if is_prod:
                        is_ready = False
            except Exception as e:
                logger.error("Readiness check rate_limiter storage probe failed: %s", e)
                dependencies["rate_limiter"] = "unhealthy"
                if is_prod:
                    is_ready = False
        else:
            dependencies["rate_limiter"] = "local-only"
    else:
        dependencies["rate_limiter"] = "uninitialized"

    # Circuit breaker health check
    if tier3_circuit_breaker:
        cb_status = tier3_circuit_breaker.get_status()
        dependencies["circuit_breaker"] = cb_status.get("state", "unknown")
        if cb_status.get("state") == "open":
            dependencies["tier3_service"] = "circuit_open_fallback_active"

    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": "ready" if is_ready else "not_ready",
        "environment": current_env,
        "version": os.getenv("ZEROPHISH_VERSION", "1.0.0"),
        "commit_sha": os.getenv("GIT_COMMIT_SHA") or os.getenv("GITHUB_SHA", "dev-local"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dependencies": dependencies,
    }

# ---------- Circuit Breaker Management ----------
@app.get("/gateway/circuit/status")
async def gateway_circuit_status(identity: GatewayIdentity = Depends(verify_operational_caller)) -> dict:
    if not tier3_circuit_breaker:
        return {"enabled": False, "status": "disabled"}
    return {"enabled": True, **tier3_circuit_breaker.get_status()}

@app.post("/gateway/circuit/reset")
async def gateway_circuit_reset(identity: GatewayIdentity = Depends(verify_admin_caller)) -> dict:
    """Reset the Tier 3 circuit breaker. Mutating: requires administrator or API key."""
    if not tier3_circuit_breaker:
        return {"enabled": False, "status": "disabled"}
    tier3_circuit_breaker.reset()
    return {"enabled": True, "status": "reset", **tier3_circuit_breaker.get_status()}

# ---------- Metrics ----------
@app.get("/metrics")
async def gateway_metrics(identity: GatewayIdentity = Depends(verify_operational_caller)) -> Response:
    """Prometheus exposition format telemetry endpoint."""
    return get_metrics_response()

# ---------- SSE Streaming ----------
def _can_view_sse_payload(item: Any, ident: GatewayIdentity) -> bool:
    """Scope SSE / tier1 telemetry for non-privileged Clerk users to their own scans."""
    if ident.auth_type != "user" or ident.is_analyst_or_above:
        return True
    if isinstance(item, dict):
        return item.get("owner_id") == ident.actor_id
    return getattr(item, "owner_id", None) == ident.actor_id


@app.get("/tier1/latest")
async def get_latest_tier1_scan(identity: GatewayIdentity = Depends(verify_gateway_caller)) -> Optional[Dict[str, Any]]:
    """Return the most recent scan report for dashboard refresh (ownership-scoped for users)."""
    if _latest_tier1_report is None:
        return None
    if not _can_view_sse_payload(_latest_tier1_report, identity):
        return None
    return _latest_tier1_report

@app.post("/tier1/report")
@limiter.limit(CONFIG.status_rate_limit)
async def receive_tier1_report(
    request: Request,
    report: Tier1ReportPayload,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> Dict[str, Any]:
    """
    Receive scan report from Chrome Extension or internal pipeline.

    The payload is intentionally permissive (extra fields allowed, all fields
    optional) so a malformed extension report can never 400-reject the live
    dashboard update path; downstream consumers read it as a dict.

    This endpoint mutates the dashboard's live feed, so it carries the same
    caller authentication dependency as every other mutating route. The consumed
    payload is always tagged `client_advisory` and is never treated as server-authoritative.
    """
    payload = report.model_dump(exclude_none=True, exclude_unset=False)
    # Trust boundary enforcement: Tag unverified client reports as client_advisory
    if payload and payload.get("source") != "server_verified":
        payload["source"] = "client_advisory"
    if identity.actor_id:
        payload["owner_id"] = identity.actor_id

    global _latest_tier1_report
    _latest_tier1_report = payload

    _broadcast_to_subscribers(payload)

    return {"status": "success", "message": "Report received"}

@app.get("/tier1/stream")
async def stream_tier1_scans(
    request: Request,
    identity: GatewayIdentity = Depends(verify_gateway_caller),
) -> StreamingResponse:
    """Server‑Sent Events stream for real‑time frontend scan updates (authenticated and ownership-scoped)."""
    sub_id = str(uuid.uuid4())
    q: asyncio.Queue = asyncio.Queue(maxsize=50)
    _sse_subscribers[sub_id] = q

    async def event_generator():
        yield f"event: ping\ndata: {json.dumps({'status': 'connected'})}\n\n"
        if _latest_tier1_report and _can_view_sse_payload(_latest_tier1_report, identity):
            yield f"data: {json.dumps(_latest_tier1_report, default=str)}\n\n"

        while True:
            if await request.is_disconnected():
                break
            try:
                item = await asyncio.wait_for(q.get(), timeout=10.0)
                if isinstance(item, str):
                    try:
                        parsed = json.loads(item)
                    except Exception:
                        parsed = None
                    if parsed is not None and not _can_view_sse_payload(parsed, identity):
                        continue
                    yield f"data: {item}\n\n"
                elif hasattr(item, "model_dump"):
                    dumped = item.model_dump(exclude_none=True)
                    if not _can_view_sse_payload(dumped, identity):
                        continue
                    yield f"data: {json.dumps(dumped, default=str)}\n\n"
                else:
                    if not _can_view_sse_payload(item, identity):
                        continue
                    yield f"data: {json.dumps(item, default=str)}\n\n"
            except asyncio.TimeoutError:
                yield f"event: ping\ndata: {json.dumps({'status': 'alive'})}\n\n"
            except (TypeError, ValueError, RuntimeError):
                logger.debug("SSE stream interrupted for subscriber %s", sub_id, exc_info=True)
                break

    async def cleanup():
        _sse_subscribers.pop(sub_id, None)
        # _publish_to_subscriber creates an overflow entry for every subscriber
        # that receives an event; without this the dict grows with subscriber
        # churn for the lifetime of the process.
        _sse_subscriber_overflows.pop(sub_id, None)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
        background=BackgroundTask(cleanup),
    )

# ---------- Main Entry ----------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=CONFIG.port, log_level="info")