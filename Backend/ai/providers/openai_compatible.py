"""
Unified OpenAI & OpenAI-Compatible BYOK Provider Adapter.

Supports OpenAI, Groq, OpenRouter, DeepSeek, Mistral, Together AI, Fireworks AI,
Cerebras, xAI, and Custom OpenAI-compatible endpoints with strict SSRF pinning.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import httpx

from security.middleware import PinnedSSRFTransport, SSRFBlockedError, resolve_safe_target
from ..errors import BYOKErrorCode, BYOKProviderError, normalize_provider_error
from .models import LLMResponse, ModelInfo, ProviderCapabilities, ProviderHealth


class OpenAICompatibleBYOKProvider:
    def __init__(
        self,
        *,
        provider_id: str,
        api_key: str,
        base_url: str,
        capabilities: Optional[ProviderCapabilities] = None,
        default_models: Optional[List[str]] = None,
    ) -> None:
        self.provider_id = provider_id
        self._api_key = api_key.strip()
        self._base_url = base_url.strip().rstrip("/")
        self.capabilities = capabilities or ProviderCapabilities(
            structured_output=True, vision=False, streaming=True, model_discovery=True
        )
        self._default_models = default_models or []

    def _validate_base_url(self) -> None:
        safe, _, _ = resolve_safe_target(self._base_url, allow_http=False)
        if not safe:
            raise BYOKProviderError(
                status=BYOKErrorCode.SSRF_BLOCKED,
                provider=self.provider_id,
                error_code="SSRF_BLOCKED",
                message=f"Endpoint URL '{self._base_url}' was blocked by ZeroPhish SSRF policy (HTTPS public endpoints only).",
                retryable=False,
                user_action_required=True,
            )

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

    def _client(self, timeout: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=PinnedSSRFTransport(allow_http=False),
        )

    async def list_models(self) -> List[ModelInfo]:
        self._validate_base_url()
        try:
            async with self._client(10.0) as client:
                resp = await client.get(f"{self._base_url}/models", headers=self._headers())
        except SSRFBlockedError as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.SSRF_BLOCKED,
                provider=self.provider_id,
                error_code="SSRF_BLOCKED",
                message="Destination blocked by SSRF security policy.",
                user_action_required=True,
            ) from exc
        except httpx.TimeoutException as exc:
            raise normalize_provider_error(self.provider_id, raw_message="timed out") from exc
        except httpx.HTTPError as exc:
            raise normalize_provider_error(self.provider_id, raw_message=str(exc)) from exc

        if resp.status_code != 200:
            raw_code, raw_msg = self._extract_error_fields(resp)
            # Some custom OpenAI-compatible servers disable /models (404) while auth is valid on /chat/completions
            if resp.status_code == 404 and self.provider_id == "custom" and self._default_models:
                return [ModelInfo(id=m, display_name=m, provider=self.provider_id) for m in self._default_models]
            raise normalize_provider_error(self.provider_id, http_status=resp.status_code, raw_message=raw_msg, raw_code=raw_code)

        data = resp.json()
        raw_list = data.get("data", []) if isinstance(data, dict) else []
        models: List[ModelInfo] = []
        for item in raw_list:
            if isinstance(item, dict) and item.get("id"):
                mid = str(item["id"])
                models.append(
                    ModelInfo(
                        id=mid,
                        display_name=str(item.get("name") or mid),
                        provider=self.provider_id,
                        context_window=item.get("context_length") or item.get("context_window"),
                        supports_structured_output=self.capabilities.structured_output,
                        supports_vision=self.capabilities.vision,
                    )
                )
        if not models and self._default_models:
            models = [ModelInfo(id=m, display_name=m, provider=self.provider_id) for m in self._default_models]
        return models

    async def validate_credentials(self) -> ProviderHealth:
        t0 = time.perf_counter()
        try:
            models = await self.list_models()
            latency = (time.perf_counter() - t0) * 1000.0
            return ProviderHealth(
                ok=True,
                provider=self.provider_id,
                status="verified",
                message=f"{self.provider_id} verified ({len(models)} models available).",
                latency_ms=round(latency, 2),
                discovered_models=models[:40],
            )
        except BYOKProviderError as err:
            latency = (time.perf_counter() - t0) * 1000.0
            return ProviderHealth(
                ok=False,
                provider=self.provider_id,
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
        self._validate_base_url()
        t0 = time.perf_counter()
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0.0,
            "max_tokens": max_tokens,
        }
        if self.capabilities.structured_output:
            payload["response_format"] = {"type": "json_object"}

        try:
            async with self._client(timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/chat/completions",
                    json=payload,
                    headers=self._headers(),
                )
        except SSRFBlockedError as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.SSRF_BLOCKED,
                provider=self.provider_id,
                error_code="SSRF_BLOCKED",
                message="Destination blocked by SSRF security policy.",
                user_action_required=True,
            ) from exc
        except httpx.TimeoutException as exc:
            raise normalize_provider_error(self.provider_id, raw_message="timed out") from exc
        except httpx.HTTPError as exc:
            raise normalize_provider_error(self.provider_id, raw_message=str(exc)) from exc

        latency = (time.perf_counter() - t0) * 1000.0
        if resp.status_code != 200:
            raw_code, raw_msg = self._extract_error_fields(resp)
            raise normalize_provider_error(
                self.provider_id,
                http_status=resp.status_code,
                raw_message=raw_msg,
                raw_code=raw_code,
            )

        body = resp.json()
        choices = body.get("choices", [])
        if not choices:
            raise BYOKProviderError(
                status=BYOKErrorCode.MALFORMED_RESPONSE,
                provider=self.provider_id,
                error_code="MISSING_CHOICES",
                message=f"{self.provider_id} returned no choices.",
                retryable=True,
            )

        content = (choices[0].get("message", {}).get("content") or "").strip()
        if not content:
            raise BYOKProviderError(
                status=BYOKErrorCode.MALFORMED_RESPONSE,
                provider=self.provider_id,
                error_code="EMPTY_RESPONSE",
                message=f"{self.provider_id} returned empty message content.",
                retryable=True,
            )

        usage_raw = body.get("usage") or {}
        usage: Dict[str, int] = {}
        if "prompt_tokens" in usage_raw:
            usage["input_tokens"] = int(usage_raw["prompt_tokens"])
        if "completion_tokens" in usage_raw:
            usage["output_tokens"] = int(usage_raw["completion_tokens"])
        if "total_tokens" in usage_raw:
            usage["total_tokens"] = int(usage_raw["total_tokens"])

        return LLMResponse(
            provider=self.provider_id,
            model=model,
            raw_text=content,
            latency_ms=round(latency, 2),
            token_usage=usage,
        )

    @staticmethod
    def _extract_error_fields(resp: httpx.Response) -> tuple[Optional[str], str]:
        raw_msg = resp.text[:400]
        raw_code = None
        try:
            err = resp.json().get("error", {})
            if isinstance(err, dict):
                raw_code = err.get("code") or err.get("type")
                raw_msg = err.get("message") or raw_msg
        except Exception:
            pass
        return raw_code, raw_msg
