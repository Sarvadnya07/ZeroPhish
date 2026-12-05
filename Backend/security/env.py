"""
Authoritative runtime environment resolution for ZeroPhish.

Precedence:
1. ZEROPHISH_ENV (used by Dockerfiles and deployment configs)
2. ENV (legacy / local dev / CI testing variable)
3. "development" (default)
"""

from __future__ import annotations

import os


def resolve_runtime_env(default: str = "development") -> str:
    """Return normalized lowercase runtime environment name."""
    raw = os.getenv("ZEROPHISH_ENV") or os.getenv("ENV") or default or "development"
    resolved = str(raw).strip().lower()
    return resolved or "development"


def is_production_env(default: str = "development") -> bool:
    """Return True if running in production mode."""
    return resolve_runtime_env(default=default) == "production"


def is_testing_env(default: str = "development") -> bool:
    """Return True if running in automated testing mode."""
    return resolve_runtime_env(default=default) in ("test", "testing")
