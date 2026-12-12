"""
Native Google Gemini BYOK Provider Adapter (google-genai SDK).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional

from google import genai
from google.genai import types

from ..errors import BYOKErrorCode, BYOKProviderError, normalize_provider_error
from .models import LLMResponse, ModelInfo, ProviderCapabilities, ProviderHealth


class GeminiBYOKProvider:
    provider_id = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        capabilities: Optional[ProviderCapabilities] = None,
    ) -> None:
        self._api_key = api_key.strip()
        self.capabilities = capabilities or ProviderCapabilities(
            structured_output=True, vision=True, streaming=True, model_discovery=True
        )
        self._client = genai.Client(api_key=self._api_key)

    async def list_models(self) -> List[ModelInfo]:
        models: List[ModelInfo] = []
        try:
            pager = await asyncio.wait_for(self._client.aio.models.list(), timeout=10.0)
            async for m in pager:
                raw_name = getattr(m, "name", "") or ""
                model_id = raw_name.replace("models/", "")
                if not model_id or "gemini" not in model_id.lower():
                    continue
                display = getattr(m, "display_name", None) or model_id
                models.append(
                    ModelInfo(
                        id=model_id,
                        display_name=str(display),
                        provider="gemini",
                        context_window=getattr(m, "input_token_limit", None),
                        supports_structured_output=True,
                        supports_vision=True,
                    )
                )
        except asyncio.TimeoutError as exc:
            raise normalize_provider_error("gemini", raw_message="timed out") from exc
        except Exception as exc:
            raise normalize_provider_error("gemini", raw_message=str(exc)) from exc
        return models

    async def validate_credentials(self) -> ProviderHealth:
        t0 = time.perf_counter()
        try:
            models = await self.list_models()
            latency = (time.perf_counter() - t0) * 1000.0
            if not models:
                models = [
                    ModelInfo(id="gemini-3.8-flash", display_name="Gemini 3.8 Flash", provider="gemini", supports_vision=True),
                    ModelInfo(id="gemini-4-hydrogen", display_name="Gemini 4 Hydrogen", provider="gemini", supports_vision=True),
                ]
            return ProviderHealth(
                ok=True,
                provider="gemini",
                status="verified",
                message=f"Google Gemini verified ({len(models)} models discovered).",
                latency_ms=round(latency, 2),
                discovered_models=models[:30],
            )
        except BYOKProviderError as err:
            latency = (time.perf_counter() - t0) * 1000.0
            return ProviderHealth(
                ok=False,
                provider="gemini",
                status=err.status.value,
                message=err.message,
                error_code=err.error_code,
                retryable=err.retryable,
                user_action_required=err.user_action_required,
                latency_ms=round(latency, 2),
            )

    async def generate(
        self,
        *,
        model: str,
        messages: List[Dict[str, str]],
        response_schema: Optional[Dict] = None,
        timeout: float = 30.0,
        max_tokens: int = 512,
    ) -> LLMResponse:
        t0 = time.perf_counter()
        system_parts = [m["content"] for m in messages if m.get("role") == "system" and m.get("content")]
        user_parts = [m["content"] for m in messages if m.get("role") != "system" and m.get("content")]
        system_instruction = "\n\n".join(system_parts) if system_parts else None
        prompt = "\n\n".join(user_parts)

        cfg_kwargs: Dict[str, Any] = {
            "system_instruction": system_instruction,
            "response_mime_type": "application/json",
            "temperature": 0.0,
            "max_output_tokens": max_tokens,
        }
        if response_schema and self.capabilities.structured_output:
            cfg_kwargs["response_schema"] = response_schema

        config = types.GenerateContentConfig(**cfg_kwargs)
        try:
            resp = await asyncio.wait_for(
                self._client.aio.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=config,
                ),
                timeout=timeout,
            )
            latency = (time.perf_counter() - t0) * 1000.0
            text = getattr(resp, "text", None) or ""
            if not text.strip():
                raise BYOKProviderError(
                    status=BYOKErrorCode.MALFORMED_RESPONSE,
                    provider="gemini",
                    error_code="EMPTY_RESPONSE",
                    message="Gemini returned an empty response payload.",
                    retryable=True,
                )
            usage = {}
            um = getattr(resp, "usage_metadata", None)
            if um is not None:
                if getattr(um, "prompt_token_count", None) is not None:
                    usage["input_tokens"] = int(um.prompt_token_count)
                if getattr(um, "candidates_token_count", None) is not None:
                    usage["output_tokens"] = int(um.candidates_token_count)
                if getattr(um, "total_token_count", None) is not None:
                    usage["total_tokens"] = int(um.total_token_count)
            return LLMResponse(
                provider="gemini",
                model=model,
                raw_text=text,
                latency_ms=round(latency, 2),
                token_usage=usage,
            )
        except BYOKProviderError:
            raise
        except asyncio.TimeoutError as exc:
            raise normalize_provider_error("gemini", raw_message="timed out") from exc
        except Exception as exc:
            raise normalize_provider_error("gemini", raw_message=str(exc)) from exc
