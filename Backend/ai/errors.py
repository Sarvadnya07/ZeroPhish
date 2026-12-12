"""
Normalized BYOK Provider Error Classification.

Distinguishes recoverable credential/billing/model configuration failures from
transient outages so ZeroPhish never retries invalid keys or silently reports SAFE.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


class BYOKErrorCode(str, Enum):
    AUTHENTICATION_FAILED = "authentication_failed"
    QUOTA_EXCEEDED = "quota_exceeded"
    RATE_LIMITED = "rate_limited"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    UNSUPPORTED_MODEL = "unsupported_model"
    TIMEOUT = "timeout"
    MALFORMED_RESPONSE = "malformed_response"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    SSRF_BLOCKED = "ssrf_blocked"
    CONFIGURATION_ERROR = "configuration_error"


@dataclass
class BYOKProviderError(Exception):
    """Structured error raised or returned by BYOK provider adapters."""

    status: BYOKErrorCode
    provider: str
    error_code: str
    message: str
    retryable: bool = False
    user_action_required: bool = False
    http_status: Optional[int] = None

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "provider": self.provider,
            "error_code": self.error_code,
            "message": self.message,
            "retryable": self.retryable,
            "user_action_required": self.user_action_required,
        }


def normalize_provider_error(
    provider: str,
    *,
    http_status: Optional[int] = None,
    raw_message: str = "",
    raw_code: Optional[str] = None,
) -> BYOKProviderError:
    """Map raw provider HTTP/SDK failures into a structured BYOKProviderError."""
    msg_lower = (raw_message or "").lower()
    code_upper = (raw_code or "").upper()

    # Specific Gemini invalid-key / authentication signature
    if (
        "api_key_invalid" in msg_lower
        or "api_key_invalid" in code_upper.lower()
        or "api key not valid" in msg_lower
        or "invalid_api_key" in msg_lower
        or "incorrect api key" in msg_lower
        or "authentication_error" in msg_lower
        or http_status in (401, 403)
    ):
        err_code = "API_KEY_INVALID" if "api_key_invalid" in msg_lower or provider == "gemini" else (code_upper or "AUTHENTICATION_FAILED")
        if provider == "gemini":
            friendly = (
                "Gemini authentication failed. The configured API key was rejected. "
                "Check the key, confirm that it belongs to the intended Google AI Studio project, "
                "or replace it with another credential."
            )
        else:
            friendly = (
                f"{provider} authentication failed. The configured API key was rejected. "
                "Check that you entered a valid API platform key (not a consumer subscription login) and replace it if needed."
            )
        return BYOKProviderError(
            status=BYOKErrorCode.AUTHENTICATION_FAILED,
            provider=provider,
            error_code=err_code,
            message=friendly,
            retryable=False,
            user_action_required=True,
            http_status=http_status,
        )

    if (
        "insufficient_quota" in msg_lower
        or "billing" in msg_lower
        or "credit balance" in msg_lower
        or "exceeded your current quota" in msg_lower
        or "resource_exhausted" in msg_lower and "quota" in msg_lower
    ):
        return BYOKProviderError(
            status=BYOKErrorCode.QUOTA_EXCEEDED,
            provider=provider,
            error_code=code_upper or "QUOTA_EXCEEDED",
            message=f"{provider} rejected the request due to insufficient quota or billing limits. Check your provider billing settings.",
            retryable=False,
            user_action_required=True,
            http_status=http_status,
        )

    if http_status == 429 or "rate limit" in msg_lower or "rate_limit" in msg_lower or "too many requests" in msg_lower:
        return BYOKProviderError(
            status=BYOKErrorCode.RATE_LIMITED,
            provider=provider,
            error_code=code_upper or "RATE_LIMITED",
            message=f"{provider} rate limit reached. Retry after backoff or switch to a fallback provider.",
            retryable=True,
            user_action_required=False,
            http_status=429,
        )

    if http_status == 404 or "model_not_found" in msg_lower or "does not exist" in msg_lower or "not found for api version" in msg_lower:
        return BYOKProviderError(
            status=BYOKErrorCode.UNSUPPORTED_MODEL,
            provider=provider,
            error_code=code_upper or "UNSUPPORTED_MODEL",
            message=f"Selected model is unavailable or unsupported on {provider}. Please select a different model.",
            retryable=False,
            user_action_required=True,
            http_status=http_status,
        )

    if "timeout" in msg_lower or "timed out" in msg_lower:
        return BYOKProviderError(
            status=BYOKErrorCode.TIMEOUT,
            provider=provider,
            error_code=code_upper or "TIMEOUT",
            message=f"{provider} request timed out.",
            retryable=True,
            user_action_required=False,
            http_status=http_status,
        )

    return BYOKProviderError(
        status=BYOKErrorCode.PROVIDER_UNAVAILABLE,
        provider=provider,
        error_code=code_upper or "PROVIDER_ERROR",
        message=f"{provider} is temporarily unavailable ({http_status or 'transport error'}).",
        retryable=True,
        user_action_required=False,
        http_status=http_status,
    )
