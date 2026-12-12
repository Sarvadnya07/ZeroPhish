"""
Provider-Agnostic Semantic Analysis Service with BYOK Routing, Privacy Controls,
Bounded Retries, Output Validation, and Per-User Attribution.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Dict, List, Optional, Tuple

from models.gateway_models import Tier3Result, TierStatus
from tier_3.base import ProviderExecutionStatus, ProviderRawResponse
from tier_3.prompt import SYSTEM_INSTRUCTION, build_t3_prompt
from tier_3.validator import validate_and_normalize_response
from ..credentials.repository import StoredCredentialRecord, StoredPreferenceRecord, get_byok_repository
from ..credentials.service import BYOKService
from ..errors import BYOKErrorCode, BYOKProviderError
from ..providers.registry import build_provider_adapter, get_provider_entry

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}\b")
_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,})\b")


def redact_sensitive_content(text: str) -> str:
    """Redact emails, phone numbers, and bearer-style tokens before external LLM transmission."""
    if not text:
        return ""
    out = _TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


class SemanticAnalysisService:
    """Executes Tier 3 semantic phishing analysis using user BYOK credentials."""

    @staticmethod
    def _select_candidates(
        prefs: StoredPreferenceRecord,
        creds: List[StoredCredentialRecord],
    ) -> List[StoredCredentialRecord]:
        by_id = {c.id: c for c in creds}
        ordered: List[StoredCredentialRecord] = []

        if prefs.primary_credential_id and prefs.primary_credential_id in by_id:
            ordered.append(by_id[prefs.primary_credential_id])

        if prefs.mode == "automatic":
            for cid in prefs.fallback_order:
                if cid in by_id and by_id[cid] not in ordered:
                    ordered.append(by_id[cid])
            for c in creds:
                if c not in ordered and c.status != BYOKErrorCode.AUTHENTICATION_FAILED.value:
                    ordered.append(c)

        return ordered

    @classmethod
    async def analyze_for_user(
        cls,
        *,
        user_id: str,
        body: str,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
        timeout_override: Optional[float] = None,
    ) -> Optional[Tier3Result]:
        """
        Attempt semantic analysis using the user's BYOK configuration.

        Returns:
            - Tier3Result if the user has BYOK credentials or disabled external AI.
            - None if the user has no BYOK configuration at all (caller may fall back to system Tier 3).
        """
        repo = get_byok_repository()
        prefs = await repo.get_preferences(user_id)
        creds = await repo.list_credentials(user_id)

        if not creds and not prefs.external_ai_enabled:
            return None

        if not prefs.external_ai_enabled:
            return Tier3Result(
                score=50,
                category="AI_UNAVAILABLE",
                reasoning="External AI semantic analysis is disabled in user privacy settings; deterministic detection preserved.",
                flagged_phrases=[],
                confidence=0.0,
                requires_visual_check=False,
                status=TierStatus.FAILED,
                execution_time_ms=0.0,
                provider="disabled",
                model="none",
            )

        candidates = cls._select_candidates(prefs, creds)
        if not candidates:
            return Tier3Result(
                score=50,
                category="AI_UNAVAILABLE",
                reasoning="No active BYOK provider credential selected for semantic analysis.",
                flagged_phrases=[],
                confidence=0.0,
                requires_visual_check=False,
                status=TierStatus.FAILED,
                execution_time_ms=0.0,
                provider="none",
                model="none",
            )

        safe_body = body[: prefs.max_input_chars]
        safe_sender = sender or ""
        safe_subject = subject or ""
        if prefs.redact_pii:
            safe_body = redact_sensitive_content(safe_body)
            safe_sender = redact_sensitive_content(safe_sender)
            safe_subject = redact_sensitive_content(safe_subject)

        prompt = build_t3_prompt(safe_body, sender=safe_sender or None, subject=safe_subject or None)
        messages = [
            {"role": "system", "content": SYSTEM_INSTRUCTION},
            {"role": "user", "content": prompt},
        ]
        effective_timeout = min(timeout_override or prefs.timeout_sec, prefs.timeout_sec)

        last_err: Optional[BYOKProviderError] = None
        for idx, rec in enumerate(candidates):
            # Never retry an already known invalid credential unless user re-verified/replaced it
            if rec.status == BYOKErrorCode.AUTHENTICATION_FAILED.value:
                last_err = BYOKProviderError(
                    status=BYOKErrorCode.AUTHENTICATION_FAILED,
                    provider=rec.provider,
                    error_code=rec.last_error_code or "API_KEY_INVALID",
                    message=rec.last_error_message or f"{rec.provider} API key requires replacement.",
                    retryable=False,
                    user_action_required=True,
                )
                continue

            entry = get_provider_entry(rec.provider)
            model_id = (
                (prefs.primary_model if idx == 0 and prefs.primary_model else None)
                or rec.selected_model
                or (entry.default_models[0] if entry.default_models else "")
            )
            if not model_id:
                last_err = BYOKProviderError(
                    status=BYOKErrorCode.UNSUPPORTED_MODEL,
                    provider=rec.provider,
                    error_code="NO_MODEL_SELECTED",
                    message=f"No model selected for {rec.provider}.",
                    user_action_required=True,
                )
                continue

            api_key = BYOKService.decrypt_record(rec)
            adapter = build_provider_adapter(rec.provider, api_key=api_key, base_url=rec.base_url)

            max_attempts = 2
            for attempt in range(max_attempts):
                try:
                    llm_resp = await adapter.generate(
                        model=model_id,
                        messages=messages,
                        timeout=effective_timeout,
                    )
                    raw_resp = ProviderRawResponse(
                        provider_id=rec.provider,
                        model=model_id,
                        status=ProviderExecutionStatus.SUCCESS,
                        raw_text=llm_resp.raw_text,
                        latency_ms=llm_resp.latency_ms,
                        token_usage=llm_resp.token_usage,
                    )
                    validated = validate_and_normalize_response(raw_resp=raw_resp, original_body=body, fallback_score=50.0)
                    if validated.category in ("AI_INVALID_RESPONSE", "AI_PROVIDER_ERROR"):
                        raise BYOKProviderError(
                            status=BYOKErrorCode.MALFORMED_RESPONSE,
                            provider=rec.provider,
                            error_code=validated.category,
                            message=validated.reasoning,
                            retryable=False,
                        )

                    await BYOKService.mark_credential_outcome(rec, status="verified")
                    await BYOKService.record_usage(
                        user_id=user_id,
                        credential_id=rec.id,
                        provider=rec.provider,
                        model=model_id,
                        outcome="success",
                        latency_ms=llm_resp.latency_ms,
                        token_usage=llm_resp.token_usage,
                    )
                    return Tier3Result(
                        score=int(round(validated.threat_score)),
                        category=validated.category,
                        reasoning=validated.reasoning,
                        flagged_phrases=validated.flagged_phrases,
                        confidence=float(validated.confidence),
                        requires_visual_check=bool(validated.requires_visual_check),
                        status=TierStatus.COMPLETE,
                        execution_time_ms=llm_resp.latency_ms,
                        provider=rec.provider,
                        model=model_id,
                    )
                except BYOKProviderError as err:
                    last_err = err
                    if err.status in (BYOKErrorCode.AUTHENTICATION_FAILED, BYOKErrorCode.QUOTA_EXCEEDED):
                        await BYOKService.mark_credential_outcome(
                            rec,
                            status=err.status.value,
                            error_code=err.error_code,
                            error_message=err.message,
                        )
                    await BYOKService.record_usage(
                        user_id=user_id,
                        credential_id=rec.id,
                        provider=rec.provider,
                        model=model_id,
                        outcome=err.status.value,
                        latency_ms=0.0,
                        error_code=err.error_code,
                    )
                    if err.retryable and attempt + 1 < max_attempts:
                        await asyncio.sleep(0.25 * (attempt + 1))
                        continue
                    break

        err_status = TierStatus.TIMEOUT if (last_err and last_err.status == BYOKErrorCode.TIMEOUT) else TierStatus.FAILED
        err_cat = "AI_TIMEOUT" if err_status == TierStatus.TIMEOUT else "AI_UNAVAILABLE"
        return Tier3Result(
            score=50,
            category=err_cat,
            reasoning=(
                f"Semantic analysis unavailable ({last_err.status.value}: {last_err.message}). "
                "Deterministic Tier 1/Tier 2 verdict preserved."
                if last_err
                else "Semantic analysis unavailable; deterministic detection preserved."
            ),
            flagged_phrases=[],
            confidence=0.0,
            requires_visual_check=False,
            status=err_status,
            execution_time_ms=0.0,
            provider=last_err.provider if last_err else "none",
            model="none",
        )
