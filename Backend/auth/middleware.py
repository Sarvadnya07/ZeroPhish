"""
ZeroPhish Authorization & Security Middleware.

Provides FastAPI dependencies for authenticating Clerk session tokens,
enforcing server-side Role-Based Access Control (RBAC), and performing strict
URL-origin CSRF protection for cookie-authenticated state-changing operations.
"""

from __future__ import annotations

import logging
import os
import urllib.parse
from typing import List, Optional, Tuple

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from security.audit_logger import AuditLogger, log_authz_csrf_blocked
from security.env import resolve_runtime_env

from .clerk import ClerkTokenVerifier, ClerkVerificationError
from .models import User, UserRole
from .service import AuthService

logger = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)

_DEV_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


# ---------- Configuration ----------
class SecurityConfig(BaseModel):
    """Immutable configuration for security middleware."""

    allowed_origins: List[str]
    csrf_protection_enabled: bool = True
    cookie_name: str = "zp_session"

    @classmethod
    def from_env(cls) -> SecurityConfig:
        """Load configuration from environment."""
        raw_origins = os.getenv("ALLOWED_ORIGINS", "")
        allowed_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
        if not allowed_origins and resolve_runtime_env() != "production":
            allowed_origins = [
                "http://localhost:3000",
                "http://127.0.0.1:3000",
                "http://localhost:8000",
                "http://localhost:8001",
                "http://127.0.0.1:8001",
            ]
        cookie_name = os.getenv("SESSION_COOKIE_NAME", "zp_session")
        csrf_enabled = os.getenv("CSRF_PROTECTION_ENABLED", "true").strip().lower() == "true"
        return cls(
            allowed_origins=allowed_origins,
            csrf_protection_enabled=csrf_enabled,
            cookie_name=cookie_name,
        )


def _get_security_config() -> SecurityConfig:
    """Resolve current security configuration from environment."""
    return SecurityConfig.from_env()


_config = SecurityConfig.from_env()


# ---------- Strict Origin Parsing ----------
def _parse_strict_origin(raw_origin: str) -> Optional[Tuple[str, str, int]]:
    """
    Strictly parse an Origin header into (scheme, hostname_lower, port).
    Rejects malformed origins, credentials, paths/queries/fragments, or unknown schemes.
    """
    if not raw_origin or not isinstance(raw_origin, str):
        return None
    raw_origin = raw_origin.strip()
    if any(c in raw_origin for c in ("\r", "\n", "\x00", " ")):
        return None
    try:
        parsed = urllib.parse.urlparse(raw_origin)
    except ValueError:
        return None

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username or parsed.password:
        return None
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        return None
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else _DEFAULT_PORTS[scheme]
    return scheme, hostname, effective_port


def _parse_referer_origin(raw_referer: str) -> Optional[Tuple[str, str, int]]:
    """Strictly parse a Referer URL into its origin tuple (scheme, hostname_lower, port)."""
    if not raw_referer or not isinstance(raw_referer, str):
        return None
    raw_referer = raw_referer.strip()
    if any(c in raw_referer for c in ("\r", "\n", "\x00")):
        return None
    try:
        parsed = urllib.parse.urlparse(raw_referer)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username or parsed.password:
        return None
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else _DEFAULT_PORTS[scheme]
    return scheme, hostname, effective_port


def _parse_request_host(request: Request) -> Optional[Tuple[str, str, int]]:
    """Parse the request's scheme and Host header into (scheme, hostname_lower, port)."""
    host_header = (request.headers.get("host") or "").strip()
    if not host_header or any(c in host_header for c in ("\r", "\n", "\x00", " ", "/", "@")):
        return None
    scheme = (request.url.scheme or "http").lower()
    if scheme not in ("http", "https"):
        scheme = "https"
    try:
        parsed = urllib.parse.urlparse(f"{scheme}://{host_header}")
        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            return None
        port = parsed.port
        effective_port = port if port is not None else _DEFAULT_PORTS[scheme]
        return scheme, hostname, effective_port
    except ValueError:
        return None


def _is_origin_allowed(
    candidate: Tuple[str, str, int],
    request_origin: Tuple[str, str, int],
    allowed_origins: List[str],
    is_production: bool,
) -> bool:
    """Verify exact (scheme, hostname, port) origin match against allowed origins or same-origin."""
    cand_scheme, cand_host, cand_port = candidate

    # 1. Exact same-origin check (scheme, host, port match request host)
    req_scheme, req_host, req_port = request_origin
    if cand_host == req_host and cand_port == req_port:
        # In production, enforce matching scheme (or HTTPS behind TLS-terminating proxy)
        if not is_production or cand_scheme == req_scheme or cand_scheme == "https":
            return True

    # 2. Exact match against configured ALLOWED_ORIGINS
    for allowed in allowed_origins:
        parsed_allowed = _parse_strict_origin(allowed)
        if parsed_allowed and parsed_allowed == candidate:
            return True

    # 3. Non-production convenience: allow exact loopback hostnames only (never substring!)
    if not is_production and cand_host in _DEV_LOCAL_HOSTS and cand_scheme in ("http", "https"):
        return True

    return False


# ---------- Token Extraction ----------
def _extract_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(_bearer),
) -> tuple[Optional[str], bool]:
    """
    Extract JWT token from either Authorization header or session cookie.

    Returns:
        (token_string, from_cookie) where from_cookie is True if token came from cookie.
    """
    if credentials and credentials.credentials:
        return credentials.credentials, False

    cfg = _get_security_config()
    cookie_token = request.cookies.get("__session") or request.cookies.get(cfg.cookie_name)
    if cookie_token:
        return cookie_token, True

    return None, False


# ---------- CSRF Protection ----------
def _validate_csrf(request: Request) -> None:
    """
    Validate strict Origin/Referer for cookie-authenticated state-changing requests.
    """
    cfg = _get_security_config()
    if not cfg.csrf_protection_enabled:
        return

    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return

    req_origin = _parse_request_host(request)
    if not req_origin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or malformed Host header",
        )

    is_production = resolve_runtime_env() == "production"

    origin = request.headers.get("origin")
    if origin is not None:
        parsed_origin = _parse_strict_origin(origin)
        if parsed_origin and _is_origin_allowed(
            parsed_origin, req_origin, cfg.allowed_origins, is_production
        ):
            return
        log_authz_csrf_blocked(request.url.path, origin)
        logger.warning("CSRF Origin mismatch: origin=%s", origin[:100])
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF origin check failed",
        )

    referer = request.headers.get("referer")
    if referer is not None:
        parsed_ref = _parse_referer_origin(referer)
        if parsed_ref and _is_origin_allowed(
            parsed_ref, req_origin, cfg.allowed_origins, is_production
        ):
            return
        log_authz_csrf_blocked(request.url.path, referer)
        logger.warning("CSRF Referer mismatch: referer=%s", referer[:100])
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF referer check failed",
        )

    # Cookie-authenticated state-changing request with BOTH Origin and Referer missing:
    # reject unless an explicit X-Requested-With / X-CSRF-Token header is provided in non-prod.
    log_authz_csrf_blocked(request.url.path, "[missing_origin_and_referer]")
    logger.warning("CSRF: Missing Origin and Referer headers on cookie-authenticated %s %s", request.method, request.url.path)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="CSRF validation failed: Origin or Referer header required for cookie-authenticated requests",
    )


# ---------- Main Authentication Dependency ----------
async def require_auth(
    request: Request,
    token_info: tuple[Optional[str], bool] = Depends(_extract_token),
) -> User:
    """
    Authenticate the request and return the application User.
    """
    token, from_cookie = token_info
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    if from_cookie:
        _validate_csrf(request)

    try:
        payload = ClerkTokenVerifier.verify_token(token)
    except ClerkVerificationError as e:
        logger.info("Token verification failed: %s", e.message)
        raise HTTPException(
            status_code=e.status_code if e.status_code in (401, 403, 500) else status.HTTP_401_UNAUTHORIZED,
            detail=e.message,
        )

    clerk_user_id = payload["sub"]
    email = payload["email"]
    full_name = payload["full_name"]

    user = await AuthService.get_or_create_user(
        clerk_user_id=clerk_user_id,
        email=email,
        full_name=full_name,
    )

    if user.status.value == "suspended":
        logger.warning("Suspended user attempted access: user_id=%s", user.id)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )

    request.state.user = user
    return user


# ---------- Role-Based Access Control ----------
def require_role(*roles: UserRole):
    """Dependency factory: restricts endpoint to users with one of the specified roles."""

    async def _check(request: Request, current_user: User = Depends(require_auth)) -> User:
        if current_user.role not in roles:
            AuditLogger.log_event(
                event_type="AUTHZ_DENIED",
                user_id=current_user.id,
                details={
                    "user_role": current_user.role.value,
                    "required_roles": [r.value for r in roles],
                    "path": request.url.path,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of roles: {[r.value for r in roles]}",
            )
        logger.debug("Authorized user %s with role %s", current_user.id, current_user.role.value)
        return current_user

    return _check


_readonly_role = getattr(UserRole, "READ_ONLY", getattr(UserRole, "READONLY", UserRole.ADMIN))

require_admin = require_role(UserRole.ADMIN)
require_analyst = require_role(UserRole.ADMIN, UserRole.ANALYST)
require_readonly = require_role(UserRole.ADMIN, UserRole.ANALYST, _readonly_role)


async def attach_user(user: User = Depends(require_auth)) -> User:
    """Dependency that also attaches user to request.state for use in route handlers."""
    return user
