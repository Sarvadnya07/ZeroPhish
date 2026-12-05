"""
ZeroPhish Clerk Authentication & Token Verification Engine.
Handles cryptographic verification of Clerk session tokens (JWTs).

Security invariants:
- Single authoritative environment resolution (`ZEROPHISH_ENV` -> `ENV` -> `development`).
- Production (`production`) ALWAYS requires cryptographic JWT signature verification
  using `CLERK_JWT_KEY` and asymmetric algorithms only (RS*/ES*).
- `ZEROPHISH_TEST_AUTH` is strictly forbidden in production and can never bypass
  cryptographic verification.
- Unsigned (`alg=none`), symmetric (`HS*`), malformed, or expired tokens are rejected.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from security.env import resolve_runtime_env

try:
    import jwt  # type: ignore[import-not-found]
    from jwt import ExpiredSignatureError, InvalidKeyError, InvalidTokenError, PyJWKClient, PyJWKClientError  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - runtime dependency may be absent in some environments
    jwt = None  # type: ignore[assignment]
    PyJWKClient = None  # type: ignore[assignment,misc]

    class PyJWKClientError(Exception):
        pass

    class ExpiredSignatureError(Exception):
        pass

    class InvalidTokenError(Exception):
        pass

    class InvalidKeyError(Exception):
        pass

logger = logging.getLogger(__name__)

_DEV_DEFAULT_AUTHORIZED_PARTIES = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://localhost:8001",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8001",
]


# ---------- Custom Exceptions ----------
class ClerkVerificationError(Exception):
    """Raised when Clerk session token verification fails."""

    def __init__(self, message: str, status_code: int = 401):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ClerkConfigurationError(Exception):
    """Raised when Clerk configuration is invalid or missing."""
    pass


# ---------- Configuration Data Class ----------
@dataclass(frozen=True)
class ClerkConfig:
    """Immutable configuration for Clerk token verification."""

    jwt_key: Optional[str] = None
    jwks_url: Optional[str] = None
    issuer: Optional[str] = None
    audience: Optional[str] = None
    authorized_parties: Optional[List[str]] = None
    algorithm_whitelist: tuple = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")
    env: str = "development"
    test_mode: bool = False

    def __post_init__(self):
        if self.env == "production" and self.test_mode:
            object.__setattr__(self, "test_mode", False)
        if self.authorized_parties is None and self.env != "production":
            object.__setattr__(self, "authorized_parties", list(_DEV_DEFAULT_AUTHORIZED_PARTIES))

    @classmethod
    def from_env(cls) -> ClerkConfig:
        """Load configuration from environment variables."""
        env = resolve_runtime_env()
        raw_test_auth = os.getenv("ZEROPHISH_TEST_AUTH", "false").strip().lower() == "true"
        if env == "production" and raw_test_auth:
            logger.critical(
                "SECURITY: ZEROPHISH_TEST_AUTH=true ignored in production environment."
            )
            test_mode = False
        else:
            test_mode = raw_test_auth

        # Load JWT key
        raw_key = os.getenv("CLERK_JWT_KEY")
        if raw_key:
            raw_key = raw_key.strip()
            # Handle single-line PEM with literal \n
            if "\\n" in raw_key and "\n" not in raw_key:
                raw_key = raw_key.replace("\\n", "\n")
            # Auto-wrap if missing headers
            if raw_key and not raw_key.startswith("-----BEGIN"):
                raw_key = f"-----BEGIN PUBLIC KEY-----\n{raw_key}\n-----END PUBLIC KEY-----"
        else:
            raw_key = None

        # Load authorized parties
        raw_parties = os.getenv("CLERK_AUTHORIZED_PARTIES", "")
        if raw_parties.strip():
            authorized_parties: Optional[List[str]] = [
                p.strip() for p in raw_parties.split(",") if p.strip()
            ]
        else:
            authorized_parties = None  # __post_init__ sets dev defaults only in non-prod

        issuer = (os.getenv("CLERK_ISSUER") or "").strip() or None
        audience = (os.getenv("CLERK_AUDIENCE") or "").strip() or None
        jwks_url = (os.getenv("CLERK_JWKS_URL") or "").strip() or None
        if not jwks_url and issuer and os.getenv("CLERK_USE_JWKS", "false").strip().lower() == "true":
            jwks_url = f"{issuer.rstrip('/')}/.well-known/jwks.json"

        return cls(
            jwt_key=raw_key,
            jwks_url=jwks_url,
            issuer=issuer,
            audience=audience,
            authorized_parties=authorized_parties,
            env=env,
            test_mode=test_mode,
        )


# ---------- Token Verifier ----------
class ClerkTokenVerifier:
    """
    Verifies Clerk session tokens (JWTs).

    Supports two modes:
    1. **Production mode**: Validates cryptographic signature using CLERK_JWT_KEY (PEM)
       and asymmetric algorithms only.
    2. **Development/Testing mode**: If no CLERK_JWT_KEY is configured and env != 'production',
       verifies token structure/expiry without signature validation, or handles test tokens
       when ZEROPHISH_TEST_AUTH=true.
    """

    _config: Optional[ClerkConfig] = None
    _config_env_key: Optional[Tuple[str, ...]] = None
    _jwks_clients: Dict[str, Any] = {}

    @classmethod
    def _current_env_key(cls) -> Tuple[str, ...]:
        return (
            resolve_runtime_env(),
            os.getenv("ZEROPHISH_TEST_AUTH", ""),
            os.getenv("CLERK_JWT_KEY", ""),
            os.getenv("CLERK_JWKS_URL", ""),
            os.getenv("CLERK_USE_JWKS", ""),
            os.getenv("CLERK_ISSUER", ""),
            os.getenv("CLERK_AUDIENCE", ""),
            os.getenv("CLERK_AUTHORIZED_PARTIES", ""),
        )

    @classmethod
    def _get_config(cls) -> ClerkConfig:
        """Resolve config lazily and refresh automatically if relevant env vars change."""
        key = cls._current_env_key()
        if cls._config is None or cls._config_env_key != key:
            cls._config = ClerkConfig.from_env()
            cls._config_env_key = key
        return cls._config

    @classmethod
    def reset_config(cls) -> None:
        """Clear cached config and JWKS clients (useful in tests)."""
        cls._config = None
        cls._config_env_key = None
        cls._jwks_clients.clear()

    @classmethod
    def validate_production_config(cls) -> None:
        """
        Validate mandatory Clerk verification configuration in production.
        Raises ClerkConfigurationError if misconfigured.
        """
        config = cls._get_config()
        if config.env != "production":
            return
        if os.getenv("ZEROPHISH_TEST_AUTH", "false").strip().lower() == "true":
            logger.critical("FATAL: ZEROPHISH_TEST_AUTH cannot be enabled in production.")
            raise ClerkConfigurationError(
                "ZEROPHISH_TEST_AUTH must not be enabled in production environment."
            )
        if not config.jwt_key and not config.jwks_url:
            logger.critical("FATAL: Neither CLERK_JWT_KEY nor CLERK_JWKS_URL is configured in production mode.")
            raise ClerkConfigurationError(
                "Production environment requires CLERK_JWT_KEY or CLERK_JWKS_URL to be configured."
            )
        if jwt is None:
            raise ClerkConfigurationError("PyJWT library is required in production.")

    @classmethod
    def _get_jwks_client(cls, jwks_url: str, force_refresh: bool = False) -> Any:
        if PyJWKClient is None:
            raise ClerkVerificationError("PyJWKClient library not available", status_code=500)
        if force_refresh or jwks_url not in cls._jwks_clients:
            cls._jwks_clients[jwks_url] = PyJWKClient(
                jwks_url,
                cache_jwk_set=True,
                lifespan=300,
                timeout=5,
            )
        return cls._jwks_clients[jwks_url]

    @classmethod
    def _resolve_jwks_signing_key(cls, token: str, jwks_url: str) -> Any:
        """Select signing key by JWT kid with automatic cache refresh on key rotation."""
        client = cls._get_jwks_client(jwks_url)
        try:
            return client.get_signing_key_from_jwt(token).key
        except PyJWKClientError:
            # Key may have rotated upstream; refresh JWKS once before failing.
            refreshed = cls._get_jwks_client(jwks_url, force_refresh=True)
            try:
                return refreshed.get_signing_key_from_jwt(token).key
            except PyJWKClientError as exc:
                raise ClerkVerificationError(f"Signing key resolution failed: {exc}")

    @classmethod
    def verify_token(cls, token: str) -> Dict[str, Any]:
        """
        Verify a Clerk session token and return normalized claims.
        """
        if not token or not isinstance(token, str):
            raise ClerkVerificationError("Missing or invalid token format")

        token = token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        if not token:
            raise ClerkVerificationError("Empty bearer token")

        config = cls._get_config()
        is_production = config.env == "production"

        if is_production:
            if not config.jwt_key and not config.jwks_url:
                raise ClerkVerificationError(
                    "Production environment requires CLERK_JWT_KEY or CLERK_JWKS_URL to be configured.",
                    status_code=500,
                )
            return cls._verify_production_or_configured(token, config)

        # Non-production test mode override (strictly forbidden in production above)
        if config.test_mode:
            return cls._verify_test_token(token)

        # Non-production with configured key or JWKS: enforce cryptographic verification
        if config.jwt_key or config.jwks_url:
            return cls._verify_production_or_configured(token, config)

        # Development fallback: verify claims only (no signature)
        logger.warning("⚠️  No CLERK_JWT_KEY set; verifying token structure only (not signature).")
        return cls._verify_claims_only(token)

    @classmethod
    def _verify_production_or_configured(cls, token: str, config: ClerkConfig) -> Dict[str, Any]:
        """Verify using JWKS (when configured & kid present or no static key) or static CLERK_JWT_KEY."""
        parts = token.split(".")
        if len(parts) != 3 or not parts[2].strip():
            raise ClerkVerificationError("Invalid session token: missing cryptographic signature")
        if config.jwks_url:
            try:
                header = jwt.get_unverified_header(token) if jwt is not None else {}
            except Exception as exc:
                raise ClerkVerificationError(f"Malformed JWT header: {exc}")
            if header.get("kid") or not config.jwt_key:
                signing_key = cls._resolve_jwks_signing_key(token, config.jwks_url)
                return cls._verify_with_key(token, signing_key)
        assert config.jwt_key is not None
        return cls._verify_with_key(token, config.jwt_key)

    @classmethod
    def _verify_with_key(cls, token: str, key: Any) -> Dict[str, Any]:
        """Perform full cryptographic JWT verification using a local public key (PEM)."""
        if jwt is None:
            raise ClerkVerificationError("JWT library not available", status_code=500)

        config = cls._get_config()
        parts = token.split(".")
        if len(parts) != 3 or not parts[2].strip():
            raise ClerkVerificationError("Invalid session token: missing cryptographic signature")

        try:
            try:
                unverified_headers = jwt.get_unverified_header(token)
            except Exception as e:
                raise ClerkVerificationError(f"Malformed JWT header: {e}")

            alg = unverified_headers.get("alg")
            if not alg or str(alg).lower() == "none" or alg not in config.algorithm_whitelist:
                raise ClerkVerificationError(
                    f"Unsupported token algorithm: {alg}. Allowed: {config.algorithm_whitelist}"
                )

            options: Dict[str, Any] = {
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "require": ["exp", "sub"],
            }

            decode_kwargs: Dict[str, Any] = {
                "key": key,
                "algorithms": [alg],
                "options": options,
            }
            if config.issuer:
                decode_kwargs["issuer"] = config.issuer
            if config.audience:
                decode_kwargs["audience"] = config.audience

            payload = jwt.decode(token, **decode_kwargs)
            cls._validate_authorized_party(payload)
            return cls._normalize_payload(payload)

        except ClerkVerificationError:
            raise
        except ExpiredSignatureError:
            logger.warning("Token expired")
            raise ClerkVerificationError("Session token has expired")
        except InvalidTokenError as e:
            logger.warning("Invalid token: %s", e)
            raise ClerkVerificationError(f"Invalid session token: {str(e)}")
        except InvalidKeyError as e:
            logger.error("Invalid public key configuration: %s", e)
            raise ClerkVerificationError("Server configuration error", status_code=500)
        except Exception as e:
            logger.error("Unexpected token verification error: %s", e)
            raise ClerkVerificationError(f"Token verification failed: {str(e)}")

    @classmethod
    def _verify_claims_only(cls, token: str) -> Dict[str, Any]:
        """
        Verify only the token's claims (exp, nbf, sub) without signature validation.
        Strictly restricted to non-production development environments.
        """
        config = cls._get_config()
        if config.env == "production":
            raise ClerkVerificationError(
                "Unsigned or claims-only token verification is forbidden in production.",
                status_code=500,
            )

        if jwt is None:
            raise ClerkVerificationError("JWT library not available")

        try:
            unverified_headers = jwt.get_unverified_header(token)
            alg = unverified_headers.get("alg")
            if not alg or str(alg).lower() == "none":
                raise ClerkVerificationError("Unsigned tokens (alg=none) are rejected")

            decode_kwargs: Dict[str, Any] = {
                "options": {
                    "verify_signature": False,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "require": ["exp", "sub"],
                },
                "algorithms": ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256"],
            }
            if config.issuer:
                decode_kwargs["issuer"] = config.issuer
            if config.audience:
                decode_kwargs["audience"] = config.audience

            payload = jwt.decode(token, **decode_kwargs)
            cls._validate_authorized_party(payload)
            return cls._normalize_payload(payload)
        except ClerkVerificationError:
            raise
        except ExpiredSignatureError:
            raise ClerkVerificationError("Session token has expired")
        except InvalidTokenError as e:
            raise ClerkVerificationError(f"Invalid token claims: {str(e)}")
        except Exception as e:
            raise ClerkVerificationError(f"Token claim verification failed: {str(e)}")

    @classmethod
    def _validate_authorized_party(cls, payload: Dict[str, Any]) -> None:
        """
        Validate the 'azp' (Authorized Party) claim against the configured allowlist.
        """
        azp = payload.get("azp")
        if not azp:
            return

        allowed_parties = cls._get_config().authorized_parties
        if not allowed_parties:
            return

        chrome_wildcard = "chrome-extension://*"
        if chrome_wildcard in allowed_parties and str(azp).startswith("chrome-extension://"):
            return

        if azp in allowed_parties:
            return

        logger.warning("Token azp '%s' not in authorized parties", azp)
        raise ClerkVerificationError(f"Invalid authorized party: {azp}")

    @classmethod
    def _normalize_payload(cls, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Extract and normalize user claims from the JWT payload."""
        sub = payload.get("sub")
        if not sub:
            raise ClerkVerificationError("Token missing 'sub' subject claim")

        email = (
            payload.get("email")
            or payload.get("email_address")
            or (
                payload.get("email_addresses")
                and isinstance(payload.get("email_addresses"), list)
                and payload["email_addresses"]
                and isinstance(payload["email_addresses"][0], dict)
                and payload["email_addresses"][0].get("email_address")
            )
            or f"{sub}@clerk.user"
        )
        email = str(email).strip()

        first_name = payload.get("first_name") or ""
        last_name = payload.get("last_name") or ""
        full_name = (
            payload.get("name")
            or payload.get("full_name")
            or (f"{first_name} {last_name}").strip()
            or email.split("@")[0]
        )
        full_name = str(full_name).strip()

        return {
            "sub": str(sub),
            "email": email,
            "full_name": full_name,
            "claims": payload,
        }

    @classmethod
    def _verify_test_token(cls, token: str) -> Dict[str, Any]:
        """
        Verify test tokens used in unit/integration testing (non-production only).
        """
        if cls._get_config().env == "production":
            raise ClerkVerificationError(
                "Test tokens are forbidden in production environment.",
                status_code=403,
            )

        if token.startswith("test_token_"):
            raw = token[len("test_token_"):]
            if "_" in raw:
                user_id, role = raw.rsplit("_", 1)
            else:
                user_id, role = raw, "user"
            return {
                "sub": f"user_clerk_{user_id}",
                "email": f"{user_id}@example.com",
                "full_name": f"Test User {user_id.capitalize()}",
                "claims": {"role": role, "sub": f"user_clerk_{user_id}"},
            }

        if jwt is None:
            raise ClerkVerificationError("JWT library not available")
        try:
            payload = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256"],
            )
            return cls._normalize_payload(payload)
        except Exception as e:
            raise ClerkVerificationError(f"Invalid test token: {e}")


# ---------- Convenience function for FastAPI dependency ----------
def verify_token(token: str) -> Dict[str, Any]:
    """Dependency-friendly wrapper for ClerkTokenVerifier.verify_token."""
    return ClerkTokenVerifier.verify_token(token)
