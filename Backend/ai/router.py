"""
FastAPI Router for ZeroPhish BYOK AI Provider Management & Preferences.
Enforces strict authentication and per-user tenant isolation on every endpoint.
"""

from __future__ import annotations

import logging
import os
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, status
from limits import parse as parse_rate_limit

from auth.middleware import require_auth
from auth.models import User
from security.dependencies import limiter
from .credentials.schemas import (
    AIUsageSummaryResponse,
    ProviderCapabilitiesSchema,
    ProviderCatalogItem,
    ProviderCatalogResponse,
    ProviderCredentialCreate,
    ProviderCredentialResponse,
    ProviderCredentialUpdate,
    SemanticPreferencesResponse,
    SemanticPreferencesUpdate,
    TestConnectionRequest,
    TestConnectionResponse,
)
from .credentials.service import BYOKService
from .errors import BYOKProviderError
from .providers.registry import list_supported_providers

router = APIRouter(prefix="/api/v1/ai", tags=["ai-providers"])
logger = logging.getLogger(__name__)


def byok_rate_limit(scope: str, default_limit: str, env_var: str) -> Callable[..., User]:
    """
    Per-user distributed rate-limit dependency backed by the shared security limiter.
    Derives identity strictly from `require_auth` (`current_user.id`).
    """
    async def _dependency(current_user: User = Depends(require_auth)) -> User:
        limit_str = (os.getenv(env_var) or default_limit).strip()
        try:
            limit_item = parse_rate_limit(limit_str)
            key = f"byok:{scope}:user:{current_user.id}"
            allowed = limiter._limiter.hit(limit_item, key)
        except Exception as exc:
            # Fail safely if Redis/limiter storage is temporarily unavailable; never leak internals.
            logger.warning("BYOK rate limiter check failed for scope=%s: %s", scope, type(exc).__name__)
            return current_user

        if not allowed:
            retry_after = max(1, int(getattr(limit_item, "granularity", None) and limit_item.granularity.seconds or 60))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "error_code": "RATE_LIMIT_EXCEEDED",
                    "message": "Too many AI provider requests. Please wait before trying again.",
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )
        return current_user

    return _dependency


@router.get("/providers/catalog", response_model=ProviderCatalogResponse)
async def get_provider_catalog(current_user: User = Depends(require_auth)) -> ProviderCatalogResponse:
    entries = list_supported_providers()
    return ProviderCatalogResponse(
        providers=[
            ProviderCatalogItem(
                id=e.id,
                display_name=e.display_name,
                adapter_type=e.adapter_type,
                default_base_url=e.default_base_url,
                requires_custom_base_url=e.requires_custom_base_url,
                capabilities=ProviderCapabilitiesSchema(
                    structured_output=e.capabilities.structured_output,
                    vision=e.capabilities.vision,
                    streaming=e.capabilities.streaming,
                    model_discovery=e.capabilities.model_discovery,
                ),
                api_platform_note=e.api_platform_note,
                default_models=list(e.default_models),
            )
            for e in entries
        ]
    )


@router.get("/credentials", response_model=list[ProviderCredentialResponse])
async def list_user_credentials(current_user: User = Depends(require_auth)) -> list[ProviderCredentialResponse]:
    return await BYOKService.list_credentials(current_user.id)


@router.post("/credentials", response_model=ProviderCredentialResponse, status_code=status.HTTP_201_CREATED)
async def create_user_credential(
    payload: ProviderCredentialCreate,
    current_user: User = Depends(byok_rate_limit("cred_create", "10/minute", "BYOK_RATE_LIMIT_CREDENTIAL_WRITE")),
) -> ProviderCredentialResponse:
    try:
        return await BYOKService.add_credential(current_user.id, payload)
    except BYOKProviderError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err.to_dict())


@router.patch("/credentials/{credential_id}", response_model=ProviderCredentialResponse)
async def update_user_credential(
    credential_id: str,
    payload: ProviderCredentialUpdate,
    current_user: User = Depends(byok_rate_limit("cred_update", "20/minute", "BYOK_RATE_LIMIT_CREDENTIAL_WRITE")),
) -> ProviderCredentialResponse:
    try:
        updated = await BYOKService.update_credential(current_user.id, credential_id, payload)
    except BYOKProviderError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err.to_dict())
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    return updated


@router.delete("/credentials/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user_credential(
    credential_id: str,
    current_user: User = Depends(byok_rate_limit("cred_delete", "20/minute", "BYOK_RATE_LIMIT_CREDENTIAL_WRITE")),
) -> None:
    deleted = await BYOKService.delete_credential(current_user.id, credential_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")


@router.post("/credentials/test", response_model=TestConnectionResponse)
async def test_provider_connection(
    payload: TestConnectionRequest,
    current_user: User = Depends(byok_rate_limit("cred_test", "5/minute", "BYOK_RATE_LIMIT_CREDENTIAL_TEST")),
) -> TestConnectionResponse:
    try:
        return await BYOKService.test_connection(current_user.id, payload)
    except BYOKProviderError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err.to_dict())


@router.get("/preferences", response_model=SemanticPreferencesResponse)
async def get_semantic_preferences(current_user: User = Depends(require_auth)) -> SemanticPreferencesResponse:
    return await BYOKService.get_preferences(current_user.id)


@router.put("/preferences", response_model=SemanticPreferencesResponse)
async def update_semantic_preferences(
    payload: SemanticPreferencesUpdate,
    current_user: User = Depends(byok_rate_limit("prefs_update", "20/minute", "BYOK_RATE_LIMIT_PREFERENCES")),
) -> SemanticPreferencesResponse:
    try:
        return await BYOKService.update_preferences(current_user.id, payload)
    except BYOKProviderError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err.to_dict())


@router.get("/usage", response_model=AIUsageSummaryResponse)
async def get_ai_usage(current_user: User = Depends(require_auth)) -> AIUsageSummaryResponse:
    return await BYOKService.get_usage_summary(current_user.id)
