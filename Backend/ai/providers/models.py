"""
Canonical data models for the BYOK LLM provider abstraction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ProviderCapabilities:
    structured_output: bool = True
    vision: bool = False
    streaming: bool = False
    model_discovery: bool = True


@dataclass(frozen=True)
class ModelInfo:
    id: str
    display_name: str
    provider: str
    context_window: Optional[int] = None
    supports_structured_output: bool = True
    supports_vision: bool = False


@dataclass
class ProviderHealth:
    ok: bool
    provider: str
    status: str  # verified | authentication_failed | quota_exceeded | rate_limited | provider_unavailable | ssrf_blocked
    message: str
    error_code: Optional[str] = None
    retryable: bool = False
    user_action_required: bool = False
    latency_ms: float = 0.0
    discovered_models: List[ModelInfo] = field(default_factory=list)


@dataclass
class LLMResponse:
    provider: str
    model: str
    raw_text: str
    latency_ms: float = 0.0
    token_usage: Dict[str, int] = field(default_factory=dict)
    raw_meta: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderRegistryEntry:
    id: str
    display_name: str
    adapter_type: str  # "gemini" | "openai" | "anthropic" | "openai_compatible"
    default_base_url: Optional[str]
    requires_custom_base_url: bool
    capabilities: ProviderCapabilities
    api_platform_note: str
    default_models: List[str] = field(default_factory=list)
