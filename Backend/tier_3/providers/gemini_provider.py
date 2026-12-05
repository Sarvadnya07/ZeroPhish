"""
Gemini Provider Adapter for Tier 3
==================================
Implements AIProvider for Google Gemini using the official google-genai SDK.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any, Optional

from google import genai
from google.genai import types

from ..base import AIProvider, ProviderCapabilities, ProviderExecutionStatus, ProviderRawResponse

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"


class GeminiProvider(AIProvider):
    """
    Adapter for Google Gemini models via google-genai SDK.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self._explicit_key = api_key
        self._model_name = model_name or os.getenv("T3_GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
        self._client: Optional[genai.Client] = None
        self._capabilities = ProviderCapabilities(
            provider_id="gemini",
            display_name="Google Gemini",
            text_analysis=True,
            structured_json=True,
            vision=True,
            streaming=True,
            tool_calling=True,
            max_context_tokens=1048576,
            max_output_tokens=8192,
            local=False,
            estimated_latency_ms=1200,
            requires_auth=True,
            supported_models=["gemini-3.8-flash", "gemini-3.8-pro", "gemini-2.5-flash"],
        )

        key = self._get_api_key()
        if key:
            try:
                self._client = genai.Client(api_key=key)
                logger.info("GeminiProvider initialized with model: %s", self._model_name)
            except Exception as e:
                logger.error("Failed to initialize GeminiProvider: %s", e)
                self._client = None

    def _get_api_key(self) -> Optional[str]:
        if self._explicit_key is not None:
            return self._explicit_key
        return os.getenv("GEMINI_API_KEY")

    @property
    def capabilities(self) -> ProviderCapabilities:
        return self._capabilities

    def is_available(self) -> bool:
        key = self._get_api_key()
        return bool(key and key.strip())

    async def health_check(self) -> bool:
        return self.is_available()

    def _ensure_client(self) -> Optional[genai.Client]:
        if self._client is not None:
            return self._client
        active_key = self._get_api_key()
        if active_key and active_key.strip():
            self._client = genai.Client(api_key=active_key.strip())
        return self._client

    def _map_exception_status(self, exc: Exception) -> ProviderExecutionStatus:
        err_str = str(exc).lower()
        if "quota" in err_str or "resourceexhausted" in err_str or "429" in err_str:
            return ProviderExecutionStatus.RATE_LIMITED
        if "401" in err_str or "403" in err_str or "api_key" in err_str or "unauthenticated" in err_str:
            return ProviderExecutionStatus.AUTH_ERROR
        return ProviderExecutionStatus.PROVIDER_ERROR

    async def generate_analysis(
        self,
        prompt: str,
        system_instruction: Optional[str] = None,
        timeout_sec: float = 2.5,
        **kwargs: Any,
    ) -> ProviderRawResponse:
        start_t = time.perf_counter()

        if not self.is_available():
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.UNAVAILABLE,
                error_message="Gemini API key is not configured or client failed initialization.",
            )

        try:
            client = self._ensure_client()
            if client is None:
                return ProviderRawResponse(
                    provider_id="gemini",
                    model=self._model_name,
                    status=ProviderExecutionStatus.UNAVAILABLE,
                    error_message="Gemini API key is not configured.",
                )
        except Exception as e:
            logger.error("Failed to initialize Gemini client: %s", e)
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.PROVIDER_ERROR,
                error_message=f"Gemini initialization error: {e}",
            )

        try:
            config = types.GenerateContentConfig(
                system_instruction=system_instruction,
                response_mime_type="application/json",
                temperature=0.0,
                max_output_tokens=500,
            )
            response = await asyncio.wait_for(
                client.aio.models.generate_content(
                    model=self._model_name,
                    contents=prompt,
                    config=config,
                ),
                timeout=timeout_sec,
            )

            latency_ms = (time.perf_counter() - start_t) * 1000.0
            raw_text = getattr(response, "text", None) if response else None
            if not raw_text:
                return ProviderRawResponse(
                    provider_id="gemini",
                    model=self._model_name,
                    status=ProviderExecutionStatus.INVALID_PAYLOAD,
                    latency_ms=latency_ms,
                    error_message="Gemini returned empty response text.",
                )

            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.SUCCESS,
                raw_text=raw_text,
                latency_ms=latency_ms,
            )

        except asyncio.TimeoutError:
            latency_ms = (time.perf_counter() - start_t) * 1000.0
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.TIMEOUT,
                latency_ms=latency_ms,
                error_message=f"Gemini call timed out after {timeout_sec}s.",
            )
        except Exception as e:
            latency_ms = (time.perf_counter() - start_t) * 1000.0
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=self._map_exception_status(e),
                latency_ms=latency_ms,
                error_message=f"Gemini execution error: {e}",
            )

    async def generate_multimodal_analysis(
        self,
        prompt: str,
        image_bytes: bytes,
        mime_type: str,
        system_instruction: Optional[str] = None,
        timeout_sec: float = 3.5,
        **kwargs: Any,
    ) -> ProviderRawResponse:
        start_t = time.perf_counter()

        if not self.is_available():
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.UNAVAILABLE,
                error_message="Gemini API key is not configured or client failed initialization.",
            )

        try:
            client = self._ensure_client()
            if client is None:
                return ProviderRawResponse(
                    provider_id="gemini",
                    model=self._model_name,
                    status=ProviderExecutionStatus.UNAVAILABLE,
                    error_message="Gemini API key is not configured.",
                )
        except Exception as e:
            logger.error("Failed to initialize Gemini client: %s", e)
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.PROVIDER_ERROR,
                error_message=f"Gemini initialization error: {e}",
            )

        try:
            image_part = types.Part.from_bytes(data=image_bytes, mime_type=mime_type)
            config = types.GenerateContentConfig(
                system_instruction=system_instruction,
                response_mime_type="application/json",
                temperature=0.0,
                max_output_tokens=1024,
            )
            response = await asyncio.wait_for(
                client.aio.models.generate_content(
                    model=self._model_name,
                    contents=[image_part, prompt],
                    config=config,
                ),
                timeout=timeout_sec,
            )

            latency_ms = (time.perf_counter() - start_t) * 1000.0
            raw_text = getattr(response, "text", None) if response else None
            if not raw_text:
                return ProviderRawResponse(
                    provider_id="gemini",
                    model=self._model_name,
                    status=ProviderExecutionStatus.INVALID_PAYLOAD,
                    latency_ms=latency_ms,
                    error_message="Gemini returned empty multimodal response text.",
                )

            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.SUCCESS,
                raw_text=raw_text,
                latency_ms=latency_ms,
            )

        except asyncio.TimeoutError:
            latency_ms = (time.perf_counter() - start_t) * 1000.0
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=ProviderExecutionStatus.TIMEOUT,
                latency_ms=latency_ms,
                error_message=f"Gemini multimodal call timed out after {timeout_sec}s.",
            )
        except Exception as e:
            latency_ms = (time.perf_counter() - start_t) * 1000.0
            return ProviderRawResponse(
                provider_id="gemini",
                model=self._model_name,
                status=self._map_exception_status(e),
                latency_ms=latency_ms,
                error_message=f"Gemini multimodal execution error: {e}",
            )
