"""
Pydantic Schemas for BYOK AI Provider Credentials, Preferences, and Usage.
Note: Response models never expose raw API keys.
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class ProviderCapabilitiesSchema(BaseModel):
    structured_output: bool
    vision: bool
    streaming: bool
    model_discovery: bool


class ProviderCatalogItem(BaseModel):
    id: str
    display_name: str
    adapter_type: str
    default_base_url: Optional[str] = None
    requires_custom_base_url: bool = False
    capabilities: ProviderCapabilitiesSchema
    api_platform_note: str
    default_models: List[str] = Field(default_factory=list)


class ProviderCatalogResponse(BaseModel):
    providers: List[ProviderCatalogItem]


class ModelInfoResponse(BaseModel):
    id: str
    display_name: str
    provider: str
    context_window: Optional[int] = None
    supports_structured_output: bool = True
    supports_vision: bool = False


class ProviderCredentialCreate(BaseModel):
    provider: str = Field(..., min_length=2, max_length=64)
    label: str = Field(..., min_length=1, max_length=128)
    api_key: str = Field(..., min_length=4, max_length=1024)
    base_url: Optional[str] = Field(default=None, max_length=512)
    selected_model: Optional[str] = Field(default=None, max_length=256)
    verify_on_save: bool = False


class ProviderCredentialUpdate(BaseModel):
    label: Optional[str] = Field(default=None, min_length=1, max_length=128)
    api_key: Optional[str] = Field(default=None, min_length=4, max_length=1024)
    base_url: Optional[str] = Field(default=None, max_length=512)
    selected_model: Optional[str] = Field(default=None, max_length=256)


class ProviderCredentialResponse(BaseModel):
    id: str
    provider: str
    label: str
    base_url: Optional[str] = None
    selected_model: Optional[str] = None
    masked_key: str
    key_version: str
    status: str
    last_error_code: Optional[str] = None
    last_error_message: Optional[str] = None
    last_verified_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class TestConnectionRequest(BaseModel):
    provider: Optional[str] = Field(default=None, min_length=2, max_length=64)
    api_key: Optional[str] = Field(default=None, min_length=4, max_length=1024)
    base_url: Optional[str] = Field(default=None, max_length=512)
    credential_id: Optional[str] = Field(default=None, max_length=64)


class TestConnectionResponse(BaseModel):
    ok: bool
    provider: str
    status: str
    message: str
    error_code: Optional[str] = None
    retryable: bool = False
    user_action_required: bool = False
    latency_ms: float = 0.0
    models: List[ModelInfoResponse] = Field(default_factory=list)


class SemanticPreferencesUpdate(BaseModel):
    external_ai_enabled: Optional[bool] = None
    redact_pii: Optional[bool] = None
    mode: Optional[Literal["manual", "automatic"]] = None
    primary_credential_id: Optional[str] = Field(default=None, max_length=64)
    primary_model: Optional[str] = Field(default=None, max_length=256)
    fallback_order: Optional[List[str]] = None
    max_input_chars: Optional[int] = Field(default=None, ge=500, le=32000)
    timeout_sec: Optional[float] = Field(default=None, ge=1.0, le=60.0)


class SemanticPreferencesResponse(BaseModel):
    user_id: str
    external_ai_enabled: bool
    redact_pii: bool
    mode: Literal["manual", "automatic"]
    primary_credential_id: Optional[str] = None
    primary_model: Optional[str] = None
    fallback_order: List[str] = Field(default_factory=list)
    max_input_chars: int
    timeout_sec: float
    privacy_notice: str = (
        "When external semantic analysis is enabled, email sender, subject, and body "
        "(with optional PII redaction) are transmitted to the selected third-party AI provider."
    )


class AIUsageLogResponse(BaseModel):
    id: str
    provider: str
    model: str
    outcome: str
    latency_ms: float
    input_tokens: int
    output_tokens: int
    total_tokens: int
    error_code: Optional[str] = None
    created_at: datetime


class AIUsageSummaryResponse(BaseModel):
    total_requests: int
    total_tokens: int
    by_provider: Dict[str, int]
    recent_logs: List[AIUsageLogResponse]
