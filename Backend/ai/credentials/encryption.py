"""
Authenticated Envelope Encryption (AES-256-GCM) for BYOK Provider Credentials.

Supports:
- Master key loaded outside the database (`BYOK_MASTER_KEY`)
- Versioned ciphertexts (`<version>:<nonce_b64>:<ciphertext_b64>`)
- Zero-downtime key rotation via `BYOK_PREVIOUS_KEYS` (comma-separated `ver:key`)
- Non-reversible masking (`mask_api_key`) for UI display without leaking secrets
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from typing import Dict, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security.env import is_production_env
from ..errors import BYOKErrorCode, BYOKProviderError

_DEV_FALLBACK_SEED = "zerophish-dev-ephemeral-byok-key-do-not-use-in-prod"


def _derive_32_byte_key(raw: str) -> bytes:
    stripped = raw.strip()
    try:
        decoded = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    try:
        raw_b64 = base64.b64decode(stripped)
        if len(raw_b64) == 32:
            return raw_b64
    except Exception:
        pass
    return hashlib.sha256(stripped.encode("utf-8")).digest()


class CredentialCipher:
    """Server-side AES-256-GCM cipher with versioned key rotation."""

    def __init__(
        self,
        *,
        active_version: str,
        active_key: bytes,
        key_ring: Dict[str, bytes],
    ) -> None:
        self.active_version = active_version
        self._active_key = active_key
        self._key_ring = dict(key_ring)
        self._key_ring[active_version] = active_key

    @classmethod
    def from_env(cls) -> CredentialCipher:
        active_version = (os.getenv("BYOK_KEY_VERSION") or "v1").strip()
        raw_master = (os.getenv("BYOK_MASTER_KEY") or "").strip()

        if not raw_master:
            if is_production_env():
                raise BYOKProviderError(
                    status=BYOKErrorCode.CONFIGURATION_ERROR,
                    provider="system",
                    error_code="MISSING_BYOK_MASTER_KEY",
                    message="BYOK_MASTER_KEY must be configured in production to encrypt user API credentials.",
                    user_action_required=True,
                )
            raw_master = _DEV_FALLBACK_SEED

        active_key = _derive_32_byte_key(raw_master)
        key_ring: Dict[str, bytes] = {active_version: active_key}

        prev_raw = (os.getenv("BYOK_PREVIOUS_KEYS") or "").strip()
        for entry in prev_raw.split(","):
            entry = entry.strip()
            if not entry or ":" not in entry:
                continue
            ver, k_val = entry.split(":", 1)
            ver = ver.strip()
            if ver and k_val.strip():
                key_ring[ver] = _derive_32_byte_key(k_val)

        return cls(active_version=active_version, active_key=active_key, key_ring=key_ring)

    def encrypt(self, plaintext: str, *, aad: str = "") -> Tuple[str, str]:
        """Encrypt plaintext secret; returns (encrypted_blob, active_version)."""
        nonce = secrets.token_bytes(12)
        aes = AESGCM(self._active_key)
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8") if aad else None)
        blob = (
            f"{self.active_version}:"
            f"{base64.urlsafe_b64encode(nonce).decode('ascii')}:"
            f"{base64.urlsafe_b64encode(ct).decode('ascii')}"
        )
        return blob, self.active_version

    def decrypt(self, blob: str, *, aad: str = "") -> str:
        """Decrypt versioned ciphertext blob."""
        try:
            ver, nonce_b64, ct_b64 = blob.split(":", 2)
        except ValueError as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.CONFIGURATION_ERROR,
                provider="system",
                error_code="CORRUPT_CIPHERTEXT",
                message="Stored credential ciphertext format is invalid.",
            ) from exc

        key = self._key_ring.get(ver)
        if key is None:
            raise BYOKProviderError(
                status=BYOKErrorCode.CONFIGURATION_ERROR,
                provider="system",
                error_code="UNKNOWN_KEY_VERSION",
                message=f"Encryption key version '{ver}' is unavailable for decryption.",
                user_action_required=True,
            )

        try:
            nonce = base64.urlsafe_b64decode(nonce_b64)
            ct = base64.urlsafe_b64decode(ct_b64)
            pt = AESGCM(key).decrypt(nonce, ct, aad.encode("utf-8") if aad else None)
            return pt.decode("utf-8")
        except Exception as exc:
            raise BYOKProviderError(
                status=BYOKErrorCode.CONFIGURATION_ERROR,
                provider="system",
                error_code="DECRYPTION_FAILED",
                message="Failed to decrypt stored credential.",
                user_action_required=True,
            ) from exc

    def reencrypt(self, blob: str, *, aad: str = "") -> Tuple[str, str]:
        """Re-encrypt an existing ciphertext blob under the current active key version."""
        plaintext = self.decrypt(blob, aad=aad)
        return self.encrypt(plaintext, aad=aad)


def mask_api_key(api_key: str) -> str:
    """Return a safe non-reversible display hint without exposing the key."""
    clean = (api_key or "").strip()
    if len(clean) <= 6:
        return "••••••"
    return f"{clean[:3]}••••••{clean[-4:]}"
