"""
Durable & In-Memory Repositories for BYOK Credentials, Semantic Preferences, and Usage.
Follows ZeroPhish's async bounded ThreadPoolExecutor pattern for SQLAlchemy.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from infrastructure.models import AIProviderCredentialDB, AISemanticPreferenceDB, AIUsageLogDB
from repositories.sql_repositories import _SQLSessionMixin, _async_db


@dataclass
class StoredCredentialRecord:
    id: str
    user_id: str
    provider: str
    label: str
    base_url: Optional[str]
    selected_model: Optional[str]
    encrypted_api_key: str
    key_version: str
    masked_key: str
    status: str
    last_error_code: Optional[str]
    last_error_message: Optional[str]
    last_verified_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


@dataclass
class StoredPreferenceRecord:
    user_id: str
    external_ai_enabled: bool = False
    redact_pii: bool = True
    mode: str = "manual"
    primary_credential_id: Optional[str] = None
    primary_model: Optional[str] = None
    fallback_order: List[str] = field(default_factory=list)
    max_input_chars: int = 8000
    timeout_sec: float = 15.0


@dataclass
class StoredUsageRecord:
    id: str
    user_id: str
    credential_id: Optional[str]
    provider: str
    model: str
    outcome: str
    latency_ms: float
    input_tokens: int
    output_tokens: int
    total_tokens: int
    error_code: Optional[str]
    created_at: datetime


class InMemoryBYOKRepository:
    def __init__(self) -> None:
        self._creds: Dict[str, StoredCredentialRecord] = {}
        self._prefs: Dict[str, StoredPreferenceRecord] = {}
        self._usage: List[StoredUsageRecord] = []

    async def save_credential(self, rec: StoredCredentialRecord) -> StoredCredentialRecord:
        self._creds[rec.id] = rec
        return rec

    async def get_credential(self, cred_id: str, user_id: str) -> Optional[StoredCredentialRecord]:
        rec = self._creds.get(cred_id)
        if rec and rec.user_id == user_id:
            return rec
        return None

    async def list_credentials(self, user_id: str) -> List[StoredCredentialRecord]:
        return [r for r in self._creds.values() if r.user_id == user_id]

    async def list_all_credentials(self) -> List[StoredCredentialRecord]:
        return list(self._creds.values())

    async def delete_credential(self, cred_id: str, user_id: str) -> bool:
        rec = self._creds.get(cred_id)
        if rec and rec.user_id == user_id:
            del self._creds[cred_id]
            return True
        return False

    async def get_preferences(self, user_id: str) -> StoredPreferenceRecord:
        if user_id not in self._prefs:
            self._prefs[user_id] = StoredPreferenceRecord(user_id=user_id)
        return self._prefs[user_id]

    async def save_preferences(self, pref: StoredPreferenceRecord) -> StoredPreferenceRecord:
        self._prefs[pref.user_id] = pref
        return pref

    async def record_usage(self, rec: StoredUsageRecord) -> StoredUsageRecord:
        self._usage.append(rec)
        return rec

    async def list_usage(self, user_id: str, limit: int = 50) -> List[StoredUsageRecord]:
        items = [u for u in self._usage if u.user_id == user_id]
        items.sort(key=lambda x: x.created_at, reverse=True)
        return items[:limit]


class SQLBYOKRepository(_SQLSessionMixin):
    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    @staticmethod
    def _to_cred(row: AIProviderCredentialDB) -> StoredCredentialRecord:
        return StoredCredentialRecord(
            id=str(row.id),
            user_id=str(row.user_id),
            provider=str(row.provider),
            label=str(row.label),
            base_url=row.base_url,
            selected_model=row.selected_model,
            encrypted_api_key=str(row.encrypted_api_key),
            key_version=str(row.key_version),
            masked_key=str(row.masked_key),
            status=str(row.status),
            last_error_code=row.last_error_code,
            last_error_message=row.last_error_message,
            last_verified_at=row.last_verified_at,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    @_async_db
    def save_credential(self, rec: StoredCredentialRecord) -> StoredCredentialRecord:
        with self._guarded_session() as session:
            existing = session.query(AIProviderCredentialDB).filter(AIProviderCredentialDB.id == rec.id).first()
            if existing is None:
                existing = AIProviderCredentialDB(
                    id=rec.id,
                    user_id=rec.user_id,
                    provider=rec.provider,
                    label=rec.label,
                    base_url=rec.base_url,
                    selected_model=rec.selected_model,
                    encrypted_api_key=rec.encrypted_api_key,
                    key_version=rec.key_version,
                    masked_key=rec.masked_key,
                    status=rec.status,
                    last_error_code=rec.last_error_code,
                    last_error_message=rec.last_error_message,
                    last_verified_at=rec.last_verified_at,
                    created_at=rec.created_at,
                    updated_at=rec.updated_at,
                )
                session.add(existing)
            else:
                existing.label = rec.label
                existing.base_url = rec.base_url
                existing.selected_model = rec.selected_model
                existing.encrypted_api_key = rec.encrypted_api_key
                existing.key_version = rec.key_version
                existing.masked_key = rec.masked_key
                existing.status = rec.status
                existing.last_error_code = rec.last_error_code
                existing.last_error_message = rec.last_error_message
                existing.last_verified_at = rec.last_verified_at
                existing.updated_at = rec.updated_at
            session.flush()
            return self._to_cred(existing)

    @_async_db
    def get_credential(self, cred_id: str, user_id: str) -> Optional[StoredCredentialRecord]:
        with self._session_factory() as session:
            row = (
                session.query(AIProviderCredentialDB)
                .filter(AIProviderCredentialDB.id == cred_id, AIProviderCredentialDB.user_id == user_id)
                .first()
            )
            return self._to_cred(row) if row else None

    @_async_db
    def list_credentials(self, user_id: str) -> List[StoredCredentialRecord]:
        with self._session_factory() as session:
            rows = (
                session.query(AIProviderCredentialDB)
                .filter(AIProviderCredentialDB.user_id == user_id)
                .order_by(AIProviderCredentialDB.created_at.desc())
                .all()
            )
            return [self._to_cred(r) for r in rows]

    @_async_db
    def list_all_credentials(self) -> List[StoredCredentialRecord]:
        with self._session_factory() as session:
            rows = session.query(AIProviderCredentialDB).all()
            return [self._to_cred(r) for r in rows]

    @_async_db
    def delete_credential(self, cred_id: str, user_id: str) -> bool:
        with self._guarded_session() as session:
            row = (
                session.query(AIProviderCredentialDB)
                .filter(AIProviderCredentialDB.id == cred_id, AIProviderCredentialDB.user_id == user_id)
                .first()
            )
            if row is None:
                return False
            session.delete(row)
            return True

    @_async_db
    def get_preferences(self, user_id: str) -> StoredPreferenceRecord:
        with self._session_factory() as session:
            row = session.query(AISemanticPreferenceDB).filter(AISemanticPreferenceDB.user_id == user_id).first()
            if row is None:
                return StoredPreferenceRecord(user_id=user_id)
            try:
                fb = json.loads(row.fallback_order_json or "[]")
            except Exception:
                fb = []
            return StoredPreferenceRecord(
                user_id=str(row.user_id),
                external_ai_enabled=bool(row.external_ai_enabled),
                redact_pii=bool(row.redact_pii),
                mode=str(row.mode),
                primary_credential_id=row.primary_credential_id,
                primary_model=row.primary_model,
                fallback_order=list(fb) if isinstance(fb, list) else [],
                max_input_chars=int(row.max_input_chars),
                timeout_sec=float(row.timeout_sec),
            )

    @_async_db
    def save_preferences(self, pref: StoredPreferenceRecord) -> StoredPreferenceRecord:
        with self._guarded_session() as session:
            row = session.query(AISemanticPreferenceDB).filter(AISemanticPreferenceDB.user_id == pref.user_id).first()
            now = datetime.now(timezone.utc)
            if row is None:
                row = AISemanticPreferenceDB(
                    user_id=pref.user_id,
                    external_ai_enabled=pref.external_ai_enabled,
                    redact_pii=pref.redact_pii,
                    mode=pref.mode,
                    primary_credential_id=pref.primary_credential_id,
                    primary_model=pref.primary_model,
                    fallback_order_json=json.dumps(pref.fallback_order),
                    max_input_chars=pref.max_input_chars,
                    timeout_sec=pref.timeout_sec,
                    created_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.external_ai_enabled = pref.external_ai_enabled
                row.redact_pii = pref.redact_pii
                row.mode = pref.mode
                row.primary_credential_id = pref.primary_credential_id
                row.primary_model = pref.primary_model
                row.fallback_order_json = json.dumps(pref.fallback_order)
                row.max_input_chars = pref.max_input_chars
                row.timeout_sec = pref.timeout_sec
                row.updated_at = now
            return pref

    @_async_db
    def record_usage(self, rec: StoredUsageRecord) -> StoredUsageRecord:
        with self._guarded_session() as session:
            row = AIUsageLogDB(
                id=rec.id,
                user_id=rec.user_id,
                credential_id=rec.credential_id,
                provider=rec.provider,
                model=rec.model,
                outcome=rec.outcome,
                latency_ms=rec.latency_ms,
                input_tokens=rec.input_tokens,
                output_tokens=rec.output_tokens,
                total_tokens=rec.total_tokens,
                error_code=rec.error_code,
                created_at=rec.created_at,
            )
            session.add(row)
            return rec

    @_async_db
    def list_usage(self, user_id: str, limit: int = 50) -> List[StoredUsageRecord]:
        with self._session_factory() as session:
            rows = (
                session.query(AIUsageLogDB)
                .filter(AIUsageLogDB.user_id == user_id)
                .order_by(AIUsageLogDB.created_at.desc())
                .limit(limit)
                .all()
            )
            return [
                StoredUsageRecord(
                    id=str(r.id),
                    user_id=str(r.user_id),
                    credential_id=r.credential_id,
                    provider=str(r.provider),
                    model=str(r.model),
                    outcome=str(r.outcome),
                    latency_ms=float(r.latency_ms),
                    input_tokens=int(r.input_tokens),
                    output_tokens=int(r.output_tokens),
                    total_tokens=int(r.total_tokens),
                    error_code=r.error_code,
                    created_at=r.created_at,
                )
                for r in rows
            ]


_byok_repo = None


def get_byok_repository():
    global _byok_repo
    if _byok_repo is None:
        if os.getenv("DATABASE_URL"):
            from repositories.factory import _get_session_factory
            _byok_repo = SQLBYOKRepository(_get_session_factory())
        else:
            _byok_repo = InMemoryBYOKRepository()
    return _byok_repo


def set_byok_repository(repo) -> None:
    global _byok_repo
    _byok_repo = repo


def reset_byok_repository() -> None:
    global _byok_repo
    _byok_repo = None
