"""
Common Protocol for all BYOK LLM Provider Adapters.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Protocol

from .models import LLMResponse, ModelInfo, ProviderCapabilities, ProviderHealth


class LLMProvider(Protocol):
    provider_id: str
    capabilities: ProviderCapabilities

    async def generate(
        self,
        *,
        model: str,
        messages: List[Dict[str, str]],
        response_schema: Optional[Dict] = None,
        timeout: float = 30.0,
        max_tokens: int = 512,
    ) -> LLMResponse:
        ...

    async def validate_credentials(self) -> ProviderHealth:
        ...

    async def list_models(self) -> List[ModelInfo]:
        ...
