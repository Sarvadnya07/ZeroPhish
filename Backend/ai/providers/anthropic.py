"""
Native Anthropic Claude BYOK Provider Adapter (Messages API).
Uses PinnedSSRFTransport + trust_env=False + follow_redirects=False.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

import httpx

from security.middleware import PinnedSSRFTransport, SSRFBlockedError
from ..errors import BYOKErrorCode, BYOKProviderError, normalize_provider_error
from .models import LLMResponse, ModelInfo, ProviderCapabilities, ProviderHealth

_ANTHROPIC_VERSION = "2023-06-01"


class AnthropicBYOKProvider:
    provider_id = "anthropic"

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.anthropic.com",
        capabilities: Optional[ProviderCapabilities] = None,
    ) -> None:
        self._api_key = api_key.strip()
        self._base_url = base_url.rstrip("/")
        self.capabilities = capabilities or ProviderCapabilities(
            structured_output=False, vision=True, streaming=True, model_discovery=True
        )

    def _headers(self) -> Dict[str, str]:
        return {
            "x-api-key": self._api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "content-type": "application/json",
        }

    def _client(self, timeout: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=PinnedSSRFTransport(allow_http=False),
        )

    async def list_models(self) -> List[ModelInfo]:
        try:
            async with self._client(10.0) as client:
                resp = await client.get(f"{self._base_url}/v1/models", headers=self._headers())
        except SSRFBlockedError as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.SSRF_BLOCKED,
                provider="anthropic",
                error_code="SSRF_BLOCKED",
                message="Anthropic base URL blocked by SSRF security policy.",
                user_action_required=True,
            ) from exc
        except httpx.TimeoutException as exc:
            raise normalize_provider_error("anthropic", raw_message="timed out") from exc
        except httpx.HTTPError as exc:
            raise normalize_provider_error("anthropic", raw_message=str(exc)) from exc

        if resp.status_code != 200:
            raise normalize_provider_error("anthropic", http_status=resp.status_code, raw_message=resp.text[:300])

        data = resp.json()
        models: List[ModelInfo] = []
        for item in data.get("data", []):
            mid = item.get("id")
            if mid:
                models.append(
                    ModelInfo(
                        id=str(mid),
                        display_name=str(item.get("display_name") or mid),
                        provider="anthropic",
                        supports_structured_output=False,
                        supports_vision=True,
                    )
                )
        return models

    async def validate_credentials(self) -> ProviderHealth:
        t0 = time.perf_counter()
        try:
            models = await self.list_models()
            latency = (time.perf_counter() - t0) * 1000.0
            return ProviderHealth(
                ok=True,
                provider="anthropic",
                status="verified",
                message=f"Anthropic Claude verified ({len(models)} models discovered).",
                latency_ms=round(latency, 2),
                discovered_models=models[:30],
            )
        except BYOKProviderError as err:
            latency = (time.perf_counter() - t0) * 1000.0
            return ProviderHealth(
                ok=False,
                provider="anthropic",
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
        conv_messages = [
            {"role": m["role"], "content": m["content"]}
            for m in messages
            if m.get("role") in ("user", "assistant") and m.get("content")
        ]
        payload: Dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "messages": conv_messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)

        try:
            async with self._client(timeout) as client:
                resp = await client.post(f"{self._base_url}/v1/messages", json=payload, headers=self._headers())
        except SSRFBlockedError as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.SSRF_BLOCKED,
                provider="anthropic",
                error_code="SSRF_BLOCKED",
                message="Anthropic base URL blocked by SSRF policy.",
                user_action_required=True,
            ) from exc
        except httpx.TimeoutException as exc:
            raise normalize_provider_error("anthropic", raw_message="timed out") from exc
        except httpx.HTTPError as exc:
            raise normalize_provider_error("anthropic", raw_message=str(exc)) from exc

        latency = (time.perf_counter() - t0) * 1000.0
        if resp.status_code != 200:
            raw_code = None
            raw_msg = resp.text[:400]
            try:
                err_obj = resp.json().get("error", {})
                raw_code = err_obj.get("type")
                raw_msg = err_obj.get("message", raw_msg)
            except Exception:
                pass
            raise normalize_provider_error("anthropic", http_status=resp.status_code, raw_message=raw_msg, raw_code=raw_code)

        body = resp.json()
        blocks = body.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text").strip()
        if not text:
            raise BYOKProviderError(
                status=BYOKErrorCode.MALFORMED_RESPONSE,
                provider="anthropic",
                error_code="EMPTY_RESPONSE",
                message="Anthropic returned an empty response payload.",
                retryable=True,
            )

        usage_raw = body.get("usage") or {}
        usage: Dict[str, int] = {}
        if "input_tokens" in usage_raw:
            usage["input_tokens"] = int(usage_raw["input_tokens"])
        if "output_tokens" in usage_raw:
            usage["output_tokens"] = int(usage_raw["output_tokens"])
        if usage:
            usage["total_tokens"] = usage.get("input_tokens", 0) + usage.get("output_tokens", 0)

        return LLMResponse(
            provider="anthropic",
            model=model,
            raw_text=text,
            latency_ms=round(latency, 2),
            token_usage=usage,
        )
