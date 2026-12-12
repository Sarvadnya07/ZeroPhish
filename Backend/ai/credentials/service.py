"""
Tenant-Isolated BYOK Credential, Preference, and Usage Management Service.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from security.middleware import resolve_safe_target
from ..errors import BYOKErrorCode, BYOKProviderError
from ..providers.registry import build_provider_adapter, get_provider_entry
from .encryption import CredentialCipher, mask_api_key
from .repository import (
    StoredCredentialRecord,
    StoredPreferenceRecord,
    StoredUsageRecord,
    get_byok_repository,
)
from .schemas import (
    AIUsageLogResponse,
    AIUsageSummaryResponse,
    ModelInfoResponse,
    ProviderCredentialCreate,
    ProviderCredentialResponse,
    ProviderCredentialUpdate,
    SemanticPreferencesResponse,
    SemanticPreferencesUpdate,
    TestConnectionRequest,
    TestConnectionResponse,
)

logger = logging.getLogger(__name__)


class BYOKService:
    """Manages encrypted per-user provider credentials, model preferences, and usage."""

    @staticmethod
    def _to_response(rec: StoredCredentialRecord) -> ProviderCredentialResponse:
        return ProviderCredentialResponse(
            id=rec.id,
            provider=rec.provider,
            label=rec.label,
            base_url=rec.base_url,
            selected_model=rec.selected_model,
            masked_key=rec.masked_key,
            key_version=rec.key_version,
            status=rec.status,
            last_error_code=rec.last_error_code,
            last_error_message=rec.last_error_message,
            last_verified_at=rec.last_verified_at,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )

    @staticmethod
    def _validate_custom_url_if_needed(provider_id: str, base_url: Optional[str]) -> Optional[str]:
        entry = get_provider_entry(provider_id)
        cleaned = (base_url or "").strip().rstrip("/") or None
        if entry.requires_custom_base_url:
            if not cleaned:
                raise BYOKProviderError(
                    status=BYOKErrorCode.CONFIGURATION_ERROR,
                    provider=provider_id,
                    error_code="MISSING_BASE_URL",
                    message="Custom OpenAI-compatible provider requires an HTTPS base URL.",
                    user_action_required=True,
                )
            safe, _, _ = resolve_safe_target(cleaned, allow_http=False)
            if not safe:
                raise BYOKProviderError(
                    status=BYOKErrorCode.SSRF_BLOCKED,
                    provider=provider_id,
                    error_code="SSRF_BLOCKED",
                    message="Custom provider URL blocked by SSRF security policy (public HTTPS URLs only).",
                    user_action_required=True,
                )
        elif cleaned:
            safe, _, _ = resolve_safe_target(cleaned, allow_http=False)
            if not safe:
                raise BYOKProviderError(
                    status=BYOKErrorCode.SSRF_BLOCKED,
                    provider=provider_id,
                    error_code="SSRF_BLOCKED",
                    message="Custom override base URL blocked by SSRF security policy.",
                    user_action_required=True,
                )
        return cleaned

    @classmethod
    async def add_credential(
        cls,
        user_id: str,
        payload: ProviderCredentialCreate,
    ) -> ProviderCredentialResponse:
        entry = get_provider_entry(payload.provider)
        clean_url = cls._validate_custom_url_if_needed(entry.id, payload.base_url)

        cipher = CredentialCipher.from_env()
        cred_id = f"byok_{uuid.uuid4().hex[:16]}"
        aad = f"{user_id}:{entry.id}"
        enc_blob, key_ver = cipher.encrypt(payload.api_key.strip(), aad=aad)

        now = datetime.now(timezone.utc)
        rec = StoredCredentialRecord(
            id=cred_id,
            user_id=user_id,
            provider=entry.id,
            label=payload.label.strip(),
            base_url=clean_url,
            selected_model=(payload.selected_model or "").strip() or None,
            encrypted_api_key=enc_blob,
            key_version=key_ver,
            masked_key=mask_api_key(payload.api_key),
            status="needs_verification",
            last_error_code=None,
            last_error_message=None,
            last_verified_at=None,
            created_at=now,
            updated_at=now,
        )

        if payload.verify_on_save:
            adapter = build_provider_adapter(entry.id, api_key=payload.api_key.strip(), base_url=clean_url)
            health = await adapter.validate_credentials()
            rec.status = health.status
            rec.last_error_code = health.error_code
            rec.last_error_message = None if health.ok else health.message
            if health.ok:
                rec.last_verified_at = datetime.now(timezone.utc)
                if not rec.selected_model and health.discovered_models:
                    rec.selected_model = health.discovered_models[0].id

        repo = get_byok_repository()
        saved = await repo.save_credential(rec)
        return cls._to_response(saved)

    @classmethod
    async def list_credentials(cls, user_id: str) -> List[ProviderCredentialResponse]:
        repo = get_byok_repository()
        rows = await repo.list_credentials(user_id)
        return [cls._to_response(r) for r in rows]

    @classmethod
    async def get_credential(cls, user_id: str, cred_id: str) -> Optional[ProviderCredentialResponse]:
        repo = get_byok_repository()
        rec = await repo.get_credential(cred_id, user_id)
        return cls._to_response(rec) if rec else None

    @classmethod
    async def update_credential(
        cls,
        user_id: str,
        cred_id: str,
        payload: ProviderCredentialUpdate,
    ) -> Optional[ProviderCredentialResponse]:
        repo = get_byok_repository()
        rec = await repo.get_credential(cred_id, user_id)
        if rec is None:
            return None

        if payload.label is not None:
            rec.label = payload.label.strip()
        if payload.base_url is not None:
            rec.base_url = cls._validate_custom_url_if_needed(rec.provider, payload.base_url)
        if payload.selected_model is not None:
            rec.selected_model = payload.selected_model.strip() or None
        if payload.api_key is not None:
            cipher = CredentialCipher.from_env()
            aad = f"{user_id}:{rec.provider}"
            rec.encrypted_api_key, rec.key_version = cipher.encrypt(payload.api_key.strip(), aad=aad)
            rec.masked_key = mask_api_key(payload.api_key)
            rec.status = "needs_verification"
            rec.last_error_code = None
            rec.last_error_message = None
            rec.last_verified_at = None

        rec.updated_at = datetime.now(timezone.utc)
        saved = await repo.save_credential(rec)
        return cls._to_response(saved)

    @classmethod
    async def delete_credential(cls, user_id: str, cred_id: str) -> bool:
        repo = get_byok_repository()
        deleted = await repo.delete_credential(cred_id, user_id)
        if deleted:
            prefs = await repo.get_preferences(user_id)
            changed = False
            if prefs.primary_credential_id == cred_id:
                prefs.primary_credential_id = None
                changed = True
            if cred_id in prefs.fallback_order:
                prefs.fallback_order = [cid for cid in prefs.fallback_order if cid != cred_id]
                changed = True
            if changed:
                await repo.save_preferences(prefs)
        return deleted

    @classmethod
    async def test_connection(
        cls,
        user_id: str,
        payload: TestConnectionRequest,
    ) -> TestConnectionResponse:
        repo = get_byok_repository()
        rec: Optional[StoredCredentialRecord] = None

        if payload.credential_id:
            rec = await repo.get_credential(payload.credential_id, user_id)
            if rec is None:
                raise BYOKProviderError(
                    status=BYOKErrorCode.CONFIGURATION_ERROR,
                    provider="unknown",
                    error_code="CREDENTIAL_NOT_FOUND",
                    message="Credential not found or access denied.",
                    user_action_required=True,
                )
            provider_id = rec.provider
            base_url = payload.base_url if payload.base_url is not None else rec.base_url
            api_key = payload.api_key.strip() if payload.api_key else cls.decrypt_record(rec)
        else:
            if not payload.provider or not payload.api_key:
                raise BYOKProviderError(
                    status=BYOKErrorCode.CONFIGURATION_ERROR,
                    provider=payload.provider or "unknown",
                    error_code="MISSING_CREDENTIALS",
                    message="Provide either credential_id or both provider and api_key.",
                    user_action_required=True,
                )
            provider_id = get_provider_entry(payload.provider).id
            base_url = cls._validate_custom_url_if_needed(provider_id, payload.base_url)
            api_key = payload.api_key.strip()

        adapter = build_provider_adapter(provider_id, api_key=api_key, base_url=base_url)
        health = await adapter.validate_credentials()

        if rec is not None:
            rec.status = health.status
            rec.last_error_code = health.error_code
            rec.last_error_message = None if health.ok else health.message
            if health.ok:
                rec.last_verified_at = datetime.now(timezone.utc)
            rec.updated_at = datetime.now(timezone.utc)
            await repo.save_credential(rec)

        return TestConnectionResponse(
            ok=health.ok,
            provider=health.provider,
            status=health.status,
            message=health.message,
            error_code=health.error_code,
            retryable=health.retryable,
            user_action_required=health.user_action_required,
            latency_ms=health.latency_ms,
            models=[
                ModelInfoResponse(
                    id=m.id,
                    display_name=m.display_name,
                    provider=m.provider,
                    context_window=m.context_window,
                    supports_structured_output=m.supports_structured_output,
                    supports_vision=m.supports_vision,
                )
                for m in health.discovered_models
            ],
        )

    @classmethod
    def decrypt_record(cls, rec: StoredCredentialRecord) -> str:
        """Decrypt an encrypted credential server-side right before provider invocation."""
        cipher = CredentialCipher.from_env()
        return cipher.decrypt(rec.encrypted_api_key, aad=f"{rec.user_id}:{rec.provider}")

    @classmethod
    async def mark_credential_outcome(
        cls,
        rec: StoredCredentialRecord,
        *,
        status: str,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
    ) -> None:
        repo = get_byok_repository()
        rec.status = status
        rec.last_error_code = error_code
        rec.last_error_message = error_message
        if status == "verified":
            rec.last_verified_at = datetime.now(timezone.utc)
        rec.updated_at = datetime.now(timezone.utc)
        await repo.save_credential(rec)

    @classmethod
    async def rotate_encryption_keys(cls) -> int:
        """Re-encrypt all credentials not using the active key version."""
        cipher = CredentialCipher.from_env()
        repo = get_byok_repository()
        all_creds = await repo.list_all_credentials()
        rotated = 0
        for rec in all_creds:
            if rec.key_version == cipher.active_version:
                continue
            aad = f"{rec.user_id}:{rec.provider}"
            new_blob, new_ver = cipher.reencrypt(rec.encrypted_api_key, aad=aad)
            rec.encrypted_api_key = new_blob
            rec.key_version = new_ver
            rec.updated_at = datetime.now(timezone.utc)
            await repo.save_credential(rec)
            rotated += 1
        return rotated

    @classmethod
    async def get_preferences(cls, user_id: str) -> SemanticPreferencesResponse:
        repo = get_byok_repository()
        pref = await repo.get_preferences(user_id)
        return SemanticPreferencesResponse(
            user_id=pref.user_id,
            external_ai_enabled=pref.external_ai_enabled,
            redact_pii=pref.redact_pii,
            mode="automatic" if pref.mode == "automatic" else "manual",
            primary_credential_id=pref.primary_credential_id,
            primary_model=pref.primary_model,
            fallback_order=list(pref.fallback_order),
            max_input_chars=pref.max_input_chars,
            timeout_sec=pref.timeout_sec,
        )

    @classmethod
    async def update_preferences(
        cls,
        user_id: str,
        payload: SemanticPreferencesUpdate,
    ) -> SemanticPreferencesResponse:
        repo = get_byok_repository()
        pref = await repo.get_preferences(user_id)

        if payload.external_ai_enabled is not None:
            pref.external_ai_enabled = payload.external_ai_enabled
        if payload.redact_pii is not None:
            pref.redact_pii = payload.redact_pii
        if payload.mode is not None:
            pref.mode = payload.mode
        if payload.primary_credential_id is not None:
            if payload.primary_credential_id:
                owned = await repo.get_credential(payload.primary_credential_id, user_id)
                if owned is None:
                    raise BYOKProviderError(
                        status=BYOKErrorCode.CONFIGURATION_ERROR,
                        provider="system",
                        error_code="CREDENTIAL_NOT_FOUND",
                        message="Selected primary credential does not exist or belongs to another user.",
                        user_action_required=True,
                    )
            pref.primary_credential_id = payload.primary_credential_id or None
        if payload.primary_model is not None:
            pref.primary_model = payload.primary_model.strip() or None
        if payload.fallback_order is not None:
            validated_order: List[str] = []
            for cid in payload.fallback_order:
                owned = await repo.get_credential(cid, user_id)
                if owned is None:
                    raise BYOKProviderError(
                        status=BYOKErrorCode.CONFIGURATION_ERROR,
                        provider="system",
                        error_code="CREDENTIAL_NOT_FOUND",
                        message="Fallback credential does not exist or belongs to another user.",
                        user_action_required=True,
                    )
                if cid not in validated_order:
                    validated_order.append(cid)
            pref.fallback_order = validated_order
        if payload.max_input_chars is not None:
            pref.max_input_chars = payload.max_input_chars
        if payload.timeout_sec is not None:
            pref.timeout_sec = payload.timeout_sec

        await repo.save_preferences(pref)
        return await cls.get_preferences(user_id)

    @classmethod
    async def record_usage(
        cls,
        *,
        user_id: str,
        credential_id: Optional[str],
        provider: str,
        model: str,
        outcome: str,
        latency_ms: float,
        token_usage: Optional[Dict[str, int]] = None,
        error_code: Optional[str] = None,
    ) -> None:
        usage = token_usage or {}
        rec = StoredUsageRecord(
            id=f"aiu_{uuid.uuid4().hex[:16]}",
            user_id=user_id,
            credential_id=credential_id,
            provider=provider,
            model=model,
            outcome=outcome,
            latency_ms=round(latency_ms, 2),
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
            error_code=error_code,
            created_at=datetime.now(timezone.utc),
        )
        repo = get_byok_repository()
        await repo.record_usage(rec)

    @classmethod
    async def get_usage_summary(cls, user_id: str, limit: int = 30) -> AIUsageSummaryResponse:
        repo = get_byok_repository()
        logs = await repo.list_usage(user_id, limit=limit)
        by_provider: Dict[str, int] = {}
        total_tokens = 0
        for item in logs:
            by_provider[item.provider] = by_provider.get(item.provider, 0) + 1
            total_tokens += item.total_tokens

        return AIUsageSummaryResponse(
            total_requests=len(logs),
            total_tokens=total_tokens,
            by_provider=by_provider,
            recent_logs=[
                AIUsageLogResponse(
                    id=l.id,
                    provider=l.provider,
                    model=l.model,
                    outcome=l.outcome,
                    latency_ms=l.latency_ms,
                    input_tokens=l.input_tokens,
                    output_tokens=l.output_tokens,
                    total_tokens=l.total_tokens,
                    error_code=l.error_code,
                    created_at=l.created_at,
                )
                for l in logs
            ],
        )
