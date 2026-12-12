"""
Repository Factory & Dependency Injection Provider.

Routes to SQLAlchemy when DATABASE_URL is configured, and defaults to in‑memory for testing/dev.
Enforces explicit fail‑closed error if DATABASE_URL is missing in production.
"""

from __future__ import annotations

import inspect
import logging
import os
from typing import Any, Dict, Optional, cast

from .base import (
    AnalyticsRepository,
    CacheBackend,
    IncidentRepository,
    ScanAuditRepository,
    ScanResultRepository,
    UserRepository,
    WebhookRepository,
)

logger = logging.getLogger(__name__)

_user_repo: Optional[UserRepository] = None
_incident_repo: Optional[IncidentRepository] = None
_analytics_repo: Optional[AnalyticsRepository] = None
_webhook_repo: Optional[WebhookRepository] = None
_scan_result_repo: Optional[ScanResultRepository] = None
_scan_audit_repo: Optional[ScanAuditRepository] = None
_cache_backend: Optional[CacheBackend] = None



def _check_production_persistence_requirement() -> None:
    """Fail closed in production if DATABASE_URL is missing."""
    env = (os.getenv("ZEROPHISH_ENV") or os.getenv("ENV", "development")).lower()
    if env == "production" and not os.getenv("DATABASE_URL"):
        logger.critical("FATAL: DATABASE_URL is not set in production mode.")
        raise RuntimeError("DATABASE_URL must be configured in production environment.")


def _get_session_factory():
    """Lazy import of database session factory."""
    from infrastructure.database import _SessionFactory, init_db

    init_db()
    return _SessionFactory


def _resolve_repository(
    slot_name: str,
    sql_cls_name: str,
    in_memory_cls_name: str,
    repo_type: Any,
) -> Any:
    """Resolve and cache either SQL or InMemory repository implementation."""
    current = globals()[slot_name]
    if current is None:
        _check_production_persistence_requirement()
        db_url = os.getenv("DATABASE_URL")
        if db_url:
            from . import sql_repositories

            current = getattr(sql_repositories, sql_cls_name)(_get_session_factory())
        else:
            from . import in_memory

            current = cast(repo_type, getattr(in_memory, in_memory_cls_name)())
            logger.info("Using %s (no DATABASE_URL).", in_memory_cls_name)
        globals()[slot_name] = current
    assert current is not None
    return current


def get_user_repository() -> UserRepository:
    return _resolve_repository("_user_repo", "SQLUserRepository", "InMemoryUserRepository", UserRepository)


def get_incident_repository() -> IncidentRepository:
    return _resolve_repository("_incident_repo", "SQLIncidentRepository", "InMemoryIncidentRepository", IncidentRepository)


def get_analytics_repository() -> AnalyticsRepository:
    return _resolve_repository("_analytics_repo", "SQLAnalyticsRepository", "InMemoryAnalyticsRepository", AnalyticsRepository)


def get_webhook_repository() -> WebhookRepository:
    return _resolve_repository("_webhook_repo", "SQLWebhookRepository", "InMemoryWebhookRepository", WebhookRepository)


def get_scan_result_repository() -> ScanResultRepository:
    return _resolve_repository("_scan_result_repo", "SQLScanResultRepository", "InMemoryScanResultRepository", ScanResultRepository)


def get_scan_audit_repository() -> ScanAuditRepository:
    return _resolve_repository("_scan_audit_repo", "SQLScanAuditRepository", "InMemoryScanAuditRepository", ScanAuditRepository)



def get_cache_backend() -> CacheBackend:
    global _cache_backend
    if _cache_backend is None:
        redis_url = os.getenv("REDIS_URL")
        if redis_url:
            try:
                import redis.asyncio as aioredis

                class _RedisCache:
                    def __init__(self, url: str, default_ttl: int = 300):
                        self._url = url
                        self._default_ttl = default_ttl
                        self._client = aioredis.from_url(
                            url,
                            decode_responses=True,
                            socket_connect_timeout=0.5,
                            socket_timeout=0.5,
                        )
                        from .in_memory import InMemoryCacheBackend

                        self._fallback = InMemoryCacheBackend(default_ttl)

                    async def get(self, key: str) -> Optional[str]:
                        try:
                            val = await self._client.get(key)
                            if val is not None:
                                return val
                        except Exception as e:
                            logger.debug("Redis get error for %s: %s", key, e)
                        return await self._fallback.get(key)

                    async def set(self, key: str, value: str, ttl_seconds: Optional[int] = None) -> None:
                        try:
                            ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
                            await self._client.set(key, value, ex=ttl)
                        except Exception as e:
                            logger.debug("Redis set error for %s: %s", key, e)
                        await self._fallback.set(key, value, ttl_seconds=ttl_seconds)

                    async def delete(self, key: str) -> bool:
                        res = False
                        try:
                            res = bool(await self._client.delete(key))
                        except Exception as e:
                            logger.debug("Redis delete error for %s: %s", key, e)
                        fb_res = await self._fallback.delete(key)
                        return res or fb_res

                    async def clear_prefix(self, prefix: str) -> int:
                        cleared = 0
                        try:
                            batch: list[str] = []
                            async for key in self._client.scan_iter(match=f"{prefix}*", count=200):
                                batch.append(key)
                                if len(batch) >= 200:
                                    cleared += int(await self._client.delete(*batch))
                                    batch.clear()
                            if batch:
                                cleared += int(await self._client.delete(*batch))
                        except Exception as e:
                            logger.debug("Redis scan_iter/delete error for prefix %s: %s", prefix, e)
                        cleared_fb = await self._fallback.clear_prefix(prefix)
                        return max(cleared, cleared_fb)

                    async def close(self) -> None:
                        try:
                            if hasattr(self._client, "aclose"):
                                await self._client.aclose()
                            elif hasattr(self._client, "close"):
                                res = self._client.close()
                                if inspect.isawaitable(res):
                                    await res
                        except Exception as e:
                            logger.debug("Redis cache close error: %s", e)

                    async def get_stats(self) -> Dict[str, Any]:
                        try:
                            info = await self._client.info()
                            return {
                                "status": "connected",
                                "backend": "redis",
                                "keys_count": info.get("db0", {}).get("keys", 0),
                            }
                        except Exception:
                            fb_stats = await self._fallback.get_stats()
                            fb_stats["backend"] = "in_memory (redis_fallback)"
                            return fb_stats

                _cache_backend = _RedisCache(redis_url)
                logger.info("Redis cache backend initialized.")
            except Exception as e:
                logger.warning("Failed to initialize Redis cache: %s. Falling back to in‑memory.", e)
                from .in_memory import InMemoryCacheBackend

                _cache_backend = InMemoryCacheBackend()
        else:
            from .in_memory import InMemoryCacheBackend

            _cache_backend = cast(CacheBackend, InMemoryCacheBackend())
            logger.info("Using InMemoryCacheBackend (no REDIS_URL).")
    return _cache_backend


async def close_cache_backend() -> None:
    """Close the singleton cache backend connection if open."""
    global _cache_backend
    if _cache_backend is not None and hasattr(_cache_backend, "close"):
        try:
            res = _cache_backend.close()
            if inspect.isawaitable(res):
                await res
        except Exception as e:
            logger.debug("Error closing cache backend: %s", e)


# Setter functions for dependency injection in tests
def set_user_repository(repo: UserRepository) -> None:
    global _user_repo
    _user_repo = repo


def set_incident_repository(repo: IncidentRepository) -> None:
    global _incident_repo
    _incident_repo = repo


def set_analytics_repository(repo: AnalyticsRepository) -> None:
    global _analytics_repo
    _analytics_repo = repo


def set_webhook_repository(repo: WebhookRepository) -> None:
    global _webhook_repo
    _webhook_repo = repo


def set_scan_result_repository(repo: ScanResultRepository) -> None:
    global _scan_result_repo
    _scan_result_repo = repo


def set_scan_audit_repository(repo: ScanAuditRepository) -> None:
    global _scan_audit_repo
    _scan_audit_repo = repo


def set_cache_backend(cache: CacheBackend) -> None:
    global _cache_backend
    _cache_backend = cache


def reset_repositories() -> None:
    """Reset all repository singletons for isolated testing."""
    global _user_repo, _incident_repo, _analytics_repo, _webhook_repo, _scan_result_repo, _scan_audit_repo, _cache_backend
    _user_repo = None
    _incident_repo = None
    _analytics_repo = None
    _webhook_repo = None
    _scan_result_repo = None
    _scan_audit_repo = None
    _cache_backend = None