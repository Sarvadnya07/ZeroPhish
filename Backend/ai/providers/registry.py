"""
Registry of supported BYOK LLM Providers & Adapter Factory.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from ..errors import BYOKErrorCode, BYOKProviderError
from .base import LLMProvider
from .models import ProviderCapabilities, ProviderRegistryEntry

_SUBSCRIPTION_NOTE = (
    "Requires an API platform key with active API billing/quota. "
    "Consumer subscriptions (e.g., ChatGPT Plus/Pro, Claude Pro, Gemini Advanced) are not API keys."
)

PROVIDER_REGISTRY: Dict[str, ProviderRegistryEntry] = {
    "gemini": ProviderRegistryEntry(
        id="gemini",
        display_name="Google Gemini",
        adapter_type="gemini",
        default_base_url=None,
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=True, streaming=True, model_discovery=True),
        api_platform_note=f"Create an API key in Google AI Studio. {_SUBSCRIPTION_NOTE}",
        default_models=["gemini-3.8-flash", "gemini-4-hydrogen", "gemini-3.5-flash-lite"],
    ),
    "openai": ProviderRegistryEntry(
        id="openai",
        display_name="OpenAI",
        adapter_type="openai",
        default_base_url="https://api.openai.com/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=True, streaming=True, model_discovery=True),
        api_platform_note=f"Create an API key at platform.openai.com. {_SUBSCRIPTION_NOTE}",
        default_models=["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
    ),
    "anthropic": ProviderRegistryEntry(
        id="anthropic",
        display_name="Anthropic Claude",
        adapter_type="anthropic",
        default_base_url="https://api.anthropic.com",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=False, vision=True, streaming=True, model_discovery=True),
        api_platform_note=f"Create an API key at console.anthropic.com. {_SUBSCRIPTION_NOTE}",
        default_models=["claude-3-5-haiku-latest", "claude-3-7-sonnet-latest", "claude-sonnet-4-0"],
    ),
    "groq": ProviderRegistryEntry(
        id="groq",
        display_name="Groq",
        adapter_type="openai_compatible",
        default_base_url="https://api.groq.com/openai/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note=f"Create an API key at console.groq.com. {_SUBSCRIPTION_NOTE}",
        default_models=["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
    ),
    "openrouter": ProviderRegistryEntry(
        id="openrouter",
        display_name="OpenRouter",
        adapter_type="openai_compatible",
        default_base_url="https://openrouter.ai/api/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=True, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at openrouter.ai/keys.",
        default_models=["openai/gpt-4o-mini", "anthropic/claude-3.5-haiku", "google/gemini-2.5-flash"],
    ),
    "deepseek": ProviderRegistryEntry(
        id="deepseek",
        display_name="DeepSeek",
        adapter_type="openai_compatible",
        default_base_url="https://api.deepseek.com/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at platform.deepseek.com.",
        default_models=["deepseek-chat", "deepseek-reasoner"],
    ),
    "mistral": ProviderRegistryEntry(
        id="mistral",
        display_name="Mistral AI",
        adapter_type="openai_compatible",
        default_base_url="https://api.mistral.ai/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at console.mistral.ai.",
        default_models=["mistral-small-latest", "mistral-large-latest"],
    ),
    "together": ProviderRegistryEntry(
        id="together",
        display_name="Together AI",
        adapter_type="openai_compatible",
        default_base_url="https://api.together.xyz/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at api.together.xyz.",
        default_models=["meta-llama/Llama-3.3-70B-Instruct-Turbo", "Qwen/Qwen2.5-72B-Instruct-Turbo"],
    ),
    "fireworks": ProviderRegistryEntry(
        id="fireworks",
        display_name="Fireworks AI",
        adapter_type="openai_compatible",
        default_base_url="https://api.fireworks.ai/inference/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at fireworks.ai.",
        default_models=["accounts/fireworks/models/llama-v3p3-70b-instruct"],
    ),
    "cerebras": ProviderRegistryEntry(
        id="cerebras",
        display_name="Cerebras",
        adapter_type="openai_compatible",
        default_base_url="https://api.cerebras.ai/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at cloud.cerebras.ai.",
        default_models=["llama-3.3-70b", "llama3.1-8b"],
    ),
    "xai": ProviderRegistryEntry(
        id="xai",
        display_name="xAI (Grok)",
        adapter_type="openai_compatible",
        default_base_url="https://api.x.ai/v1",
        requires_custom_base_url=False,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=True, model_discovery=True),
        api_platform_note="Create an API key at console.x.ai.",
        default_models=["grok-2-latest", "grok-beta"],
    ),
    "custom": ProviderRegistryEntry(
        id="custom",
        display_name="Custom OpenAI-Compatible Provider",
        adapter_type="openai_compatible",
        default_base_url=None,
        requires_custom_base_url=True,
        capabilities=ProviderCapabilities(structured_output=True, vision=False, streaming=False, model_discovery=True),
        api_platform_note="Provide a public HTTPS OpenAI-compatible base URL (internal/private destinations blocked by SSRF policy).",
        default_models=[],
    ),
}


def list_supported_providers() -> List[ProviderRegistryEntry]:
    return list(PROVIDER_REGISTRY.values())


def get_provider_entry(provider_id: str) -> ProviderRegistryEntry:
    entry = PROVIDER_REGISTRY.get(provider_id.strip().lower())
    if entry is None:
        raise BYOKProviderError(
            status=BYOKErrorCode.CONFIGURATION_ERROR,
            provider=provider_id,
            error_code="UNKNOWN_PROVIDER",
            message=f"Unsupported AI provider: {provider_id}",
            retryable=False,
            user_action_required=True,
        )
    return entry


def build_provider_adapter(
    provider_id: str,
    *,
    api_key: str,
    base_url: Optional[str] = None,
) -> LLMProvider:
    """Instantiate the appropriate LLMProvider adapter for a registered provider."""
    entry = get_provider_entry(provider_id)
    resolved_base_url = (base_url or "").strip() or entry.default_base_url

    if entry.requires_custom_base_url and not resolved_base_url:
        raise BYOKProviderError(
            status=BYOKErrorCode.CONFIGURATION_ERROR,
            provider=entry.id,
            error_code="MISSING_BASE_URL",
            message="Custom OpenAI-compatible provider requires an HTTPS base URL.",
            retryable=False,
            user_action_required=True,
        )

    if entry.adapter_type == "gemini":
        from .gemini import GeminiBYOKProvider
        return GeminiBYOKProvider(api_key=api_key, capabilities=entry.capabilities)

    if entry.adapter_type == "anthropic":
        from .anthropic import AnthropicBYOKProvider
        return AnthropicBYOKProvider(
            api_key=api_key,
            base_url=resolved_base_url or "https://api.anthropic.com",
            capabilities=entry.capabilities,
        )

    from .openai_compatible import OpenAICompatibleBYOKProvider
    return OpenAICompatibleBYOKProvider(
        provider_id=entry.id,
        api_key=api_key,
        base_url=resolved_base_url or "https://api.openai.com/v1",
        capabilities=entry.capabilities,
        default_models=entry.default_models,
    )
