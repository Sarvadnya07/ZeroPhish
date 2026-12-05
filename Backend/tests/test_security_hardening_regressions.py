"""
Comprehensive regression tests for ZeroPhish Step 2 security hardening:
- Authoritative ZEROPHISH_ENV / ENV resolution across Clerk, Gateway, Webhooks
- Cryptographic JWT verification in production, test-auth lockout, alg=none rejection
- Strict CSRF origin/referer verification
- Streaming request size limit (chunked/no Content-Length)
- SSRF & DNS rebinding protection + WHOIS fail-closed + exact shortener host match
- Gateway RBAC, object-level scan ownership, SSE ownership scoping, and audit rollback
- Webhook header injection / reserved header sanitization
- Email parser MIME/attachment bounds & DMARC pct validation
"""

from __future__ import annotations

import base64
import email.message
import importlib
import json
import os
import time
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from auth.clerk import ClerkConfig, ClerkConfigurationError, ClerkTokenVerifier, ClerkVerificationError
from auth.middleware import _is_origin_allowed, _parse_referer_origin, _parse_strict_origin, _validate_csrf
from auth.models import User, UserRole
from email_scanner.dns_validator import DnsValidator, PENALTY_WEAK_DMARC
from email_scanner.parser import EmlParser, MAX_MIME_PARTS
from repositories.in_memory import InMemoryScanAuditRepository, InMemoryScanResultRepository
from security.env import is_production_env, resolve_runtime_env
from security.middleware import (
    PinnedSSRFTransport,
    RequestSizeLimitMiddleware,
    resolve_safe_target,
)
from tier_2.analyzer import ThreatAnalyzer
from tier_2.whois_client import WhoisClient
from webhooks.models import WebhookEventType, WebhookSubscriptionCreate, sanitize_webhook_headers


def _generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_key, public_pem


# ---------------------------------------------------------------------------
# 1. Environment resolution & Clerk JWT enforcement
# ---------------------------------------------------------------------------

def test_authoritative_env_resolution(monkeypatch):
    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.setenv("ENV", "development")
    assert resolve_runtime_env() == "production"
    assert is_production_env() is True

    monkeypatch.delenv("ZEROPHISH_ENV")
    monkeypatch.setenv("ENV", "staging")
    assert resolve_runtime_env() == "staging"
    assert is_production_env() is False


def test_clerk_production_blocks_test_auth_and_missing_key(monkeypatch):
    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.setenv("ZEROPHISH_TEST_AUTH", "true")
    monkeypatch.delenv("CLERK_JWT_KEY", raising=False)
    ClerkTokenVerifier._cached_verifier = None

    with pytest.raises(ClerkConfigurationError, match="ZEROPHISH_TEST_AUTH must not be enabled"):
        ClerkTokenVerifier.validate_production_config()

    monkeypatch.delenv("ZEROPHISH_TEST_AUTH")
    with pytest.raises(ClerkConfigurationError, match="CLERK_JWT_KEY"):
        ClerkTokenVerifier.validate_production_config()

    cfg = ClerkConfig.from_env()
    assert cfg.env == "production"
    assert cfg.test_mode is False
    with pytest.raises(ClerkVerificationError):
        ClerkTokenVerifier.verify_token("test_admin@zerophish.io")


def test_clerk_production_rejects_unsigned_hs256_expired_and_bad_aud(monkeypatch):
    priv, pub_pem = _generate_rsa_keypair()
    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.setenv("CLERK_JWT_KEY", pub_pem)
    monkeypatch.setenv("CLERK_ISSUER", "https://clerk.example.com")
    monkeypatch.setenv("CLERK_AUDIENCE", "zerophish-api")
    ClerkTokenVerifier._cached_verifier = None

    now = int(time.time())

    # Valid RS256 token
    valid_token = jwt.encode(
        {
            "sub": "user_valid",
            "iss": "https://clerk.example.com",
            "aud": "zerophish-api",
            "exp": now + 300,
            "iat": now - 10,
            "email": "sec@example.com",
        },
        priv,
        algorithm="RS256",
    )
    claims = ClerkTokenVerifier.verify_token(valid_token)
    assert claims is not None
    assert claims["sub"] == "user_valid"

    # alg=none unsigned token
    header_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload_b64 = base64.urlsafe_b64encode(
        json.dumps({"sub": "attacker", "iss": "https://clerk.example.com", "aud": "zerophish-api", "exp": now + 300}).encode()
    ).rstrip(b"=").decode()
    unsigned_tok = f"{header_b64}.{payload_b64}."
    with pytest.raises(ClerkVerificationError):
        ClerkTokenVerifier.verify_token(unsigned_tok)

    # Symmetric HS256 confusion attack
    hs256_tok = jwt.encode(
        {"sub": "attacker", "iss": "https://clerk.example.com", "aud": "zerophish-api", "exp": now + 300},
        "secret",
        algorithm="HS256",
    )
    with pytest.raises(ClerkVerificationError):
        ClerkTokenVerifier.verify_token(hs256_tok)

    # Expired token
    expired_tok = jwt.encode(
        {"sub": "user_valid", "iss": "https://clerk.example.com", "aud": "zerophish-api", "exp": now - 120},
        priv,
        algorithm="RS256",
    )
    with pytest.raises(ClerkVerificationError):
        ClerkTokenVerifier.verify_token(expired_tok)

    # Wrong audience
    wrong_aud_tok = jwt.encode(
        {"sub": "user_valid", "iss": "https://clerk.example.com", "aud": "other-api", "exp": now + 300},
        priv,
        algorithm="RS256",
    )
    with pytest.raises(ClerkVerificationError):
        ClerkTokenVerifier.verify_token(wrong_aud_tok)


# ---------------------------------------------------------------------------
# 2. Strict CSRF protection
# ---------------------------------------------------------------------------

def test_csrf_strict_origin_and_missing_headers_rejected():
    assert _parse_strict_origin("https://app.zerophish.io:8443") == ("https", "app.zerophish.io", 8443)
    assert _parse_strict_origin("https://app.zerophish.io:8443/path") is None
    assert _parse_referer_origin("https://app.zerophish.io/dashboard?x=1") == ("https", "app.zerophish.io", 443)
    assert _is_origin_allowed(("http", "localhost.evil.com", 80), ("https", "api.zerophish.io", 443), ["http://localhost:3000"], False) is False
    assert _is_origin_allowed(("http", "localhost", 3000), ("https", "api.zerophish.io", 443), ["http://localhost:3000"], True) is True

    app = FastAPI()

    @app.post("/mutate")
    async def mutate_route():
        return {"ok": True}

    @app.middleware("http")
    async def check_csrf(request, call_next):
        try:
            _validate_csrf(request)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        return await call_next(request)

    with TestClient(app, raise_server_exceptions=False) as client:
        # Cookie auth with missing Origin & Referer must fail closed with 403
        res_missing = client.post("/mutate", cookies={"__session": "tok"})
        assert res_missing.status_code == 403

        # Substring spoofed localhost origin must fail closed
        res_spoof = client.post(
            "/mutate",
            cookies={"__session": "tok"},
            headers={"Origin": "http://localhost.evil.com"},
        )
        assert res_spoof.status_code == 403


# ---------------------------------------------------------------------------
# 3. Streaming request size limit (no Content-Length / chunked body)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_streaming_request_size_limit_rejects_oversized_without_content_length():
    async def downstream_app(scope, receive, send):
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = RequestSizeLimitMiddleware(downstream_app, max_size=64)

    async def chunked_receive():
        yield {"type": "http.request", "body": b"A" * 40, "more_body": True}
        yield {"type": "http.request", "body": b"B" * 40, "more_body": False}

    gen = chunked_receive()
    sent_messages = []

    async def send(message):
        sent_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/upload",
        "raw_path": b"/upload",
        "query_string": b"",
        "headers": [],  # No Content-Length
    }

    try:
        await mw(scope, gen.__anext__, send)
    finally:
        await gen.aclose()
    start_msg = next(m for m in sent_messages if m["type"] == "http.response.start")
    assert start_msg["status"] == 413


# ---------------------------------------------------------------------------
# 4. SSRF, DNS rebinding, WHOIS fail-closed, and exact shortener matching
# ---------------------------------------------------------------------------

def test_ssrf_blocks_nat64_and_resolves_pinned_ip(monkeypatch):
    # NAT64 embedding cloud metadata 169.254.169.254
    monkeypatch.setattr(
        "security.middleware.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (10, 1, 6, "", ("64:ff9b::169.254.169.254", port, 0, 0)),
        ],
    )
    safe, pinned_ip, orig_host = resolve_safe_target("https://rebind.example.com/hook", allow_http=False)
    assert safe is False
    assert pinned_ip is None


@pytest.mark.asyncio
async def test_pinned_ssrf_transport_rewrites_url_and_sets_host_header(monkeypatch):
    monkeypatch.setattr(
        "security.middleware.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (2, 1, 6, "", ("93.184.216.34", port)),
        ],
    )
    transport = PinnedSSRFTransport(allow_http=False)
    captured = {}

    async def fake_parent_handle(self, request):
        captured["url"] = str(request.url)
        captured["host"] = request.headers.get("host")
        captured["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, request=request)

    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", fake_parent_handle):
        async with httpx.AsyncClient(transport=transport) as client:
            resp = await client.get("https://example.com/api?v=1")
            assert resp.status_code == 200

    assert captured["url"] == "https://93.184.216.34/api?v=1"
    assert captured["host"] == "example.com"
    assert captured["sni"] == "example.com"


def test_whois_fallback_fails_closed_and_uses_pinned_ssrf():
    import tier_2.whois_client as wc

    client = WhoisClient(enable_cache=False)
    http_client = client.http_client
    assert isinstance(http_client._transport, PinnedSSRFTransport)

    with patch.dict("sys.modules", {"security.middleware": None, "Backend.security.middleware": None}):
        reloaded = importlib.reload(wc)
        assert reloaded.is_safe_url("https://example.com") is False
    importlib.reload(wc)


@pytest.mark.asyncio
async def test_tier2_shortener_exact_host_match_no_microsoft_false_positive():
    mock_track = AsyncMock(side_effect=lambda u: (u, [u]))
    with patch.object(ThreatAnalyzer, "track_redirects", new=mock_track):
        score_legit, _ = await ThreatAnalyzer._analyze_links(["https://login.microsoft.com/oauth2"])
        assert score_legit == 0
        mock_track.assert_not_called()

        score_short, _ = await ThreatAnalyzer._analyze_links(["https://t.co/abc123"])
        assert score_short >= 5
        mock_track.assert_called_once_with("https://t.co/abc123")


# ---------------------------------------------------------------------------
# 5. Gateway RBAC, ownership isolation, POST-only reset, and rollback
# ---------------------------------------------------------------------------

def test_gateway_authorization_matrix_and_ownership(monkeypatch, tmp_path):
    import gateway

    user_a = User(
        id="user_a",
        clerk_user_id="clerk_a",
        email="a@example.com",
        full_name="User A",
        role=UserRole.USER,
    )
    user_b = User(
        id="user_b",
        clerk_user_id="clerk_b",
        email="b@example.com",
        full_name="User B",
        role=UserRole.USER,
    )
    analyst = User(
        id="analyst_1",
        clerk_user_id="clerk_analyst",
        email="analyst@example.com",
        full_name="Analyst",
        role=UserRole.ANALYST,
    )
    admin = User(
        id="admin_1",
        clerk_user_id="clerk_admin",
        email="admin@example.com",
        full_name="Admin",
        role=UserRole.ADMIN,
    )

    token_map = {
        "tok_a": user_a,
        "tok_b": user_b,
        "tok_analyst": analyst,
        "tok_admin": admin,
    }

    async def fake_require_auth(request, extracted=None):
        auth_h = request.headers.get("authorization", "")
        tok = auth_h.replace("Bearer ", "").strip()
        if tok in token_map:
            return token_map[tok]
        raise HTTPException(status_code=401, detail="Unauthorized")

    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.setenv("API_KEY", "prod_secret_key")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'gw_authz.db'}")

    mem_scan_repo = InMemoryScanResultRepository()
    mem_audit_repo = InMemoryScanAuditRepository()

    with patch("gateway.get_domain_age", return_value=365), \
         patch("gateway._finalize_tier3"), \
         patch("gateway.get_scan_result_repository", return_value=mem_scan_repo), \
         patch("gateway.get_scan_audit_repository", return_value=mem_audit_repo), \
         patch.dict(os.environ, {"ML_ENABLED": "false"}), \
         patch("auth.middleware.require_auth", side_effect=fake_require_auth):
        client = TestClient(gateway.app)

        # GET /gateway/circuit/reset must be 405
        assert client.get("/gateway/circuit/reset", headers={"X-API-Key": "prod_secret_key"}).status_code == 405

        # Regular user denied operational & admin routes
        assert client.get("/cache/stats", headers={"Authorization": "Bearer tok_a"}).status_code == 403
        assert client.get("/metrics", headers={"Authorization": "Bearer tok_a"}).status_code == 403
        assert client.get("/gateway/circuit/status", headers={"Authorization": "Bearer tok_a"}).status_code == 403
        assert client.delete("/cache/clear", headers={"Authorization": "Bearer tok_a"}).status_code == 403
        assert client.post("/gateway/circuit/reset", headers={"Authorization": "Bearer tok_a"}).status_code == 403

        # Analyst allowed operational read, denied admin write
        assert client.get("/cache/stats", headers={"Authorization": "Bearer tok_analyst"}).status_code == 200
        assert client.get("/gateway/circuit/status", headers={"Authorization": "Bearer tok_analyst"}).status_code == 200
        assert client.delete("/cache/clear", headers={"Authorization": "Bearer tok_analyst"}).status_code == 403
        assert client.post("/gateway/circuit/reset", headers={"Authorization": "Bearer tok_analyst"}).status_code == 403

        # Admin allowed admin write
        assert client.post("/gateway/circuit/reset", headers={"Authorization": "Bearer tok_admin"}).status_code == 200

        # Production /health hides worker_id
        health = client.get("/health").json()
        assert "worker_id" not in health["sse"]

        # User A creates scan
        scan_resp = client.post(
            "/gateway/scan",
            headers={"Authorization": "Bearer tok_a"},
            json={"sender": "phish@example.com", "body": "Verify password now", "links": []},
        )
        assert scan_resp.status_code == 200
        scan_id = scan_resp.json()["scan_id"]
        assert scan_resp.json()["owner_id"] == "user:user_a"

        # User A can access own scan + audit + tier1/latest
        assert client.get(f"/gateway/status/{scan_id}", headers={"Authorization": "Bearer tok_a"}).status_code == 200
        assert client.get(f"/gateway/result/{scan_id}", headers={"Authorization": "Bearer tok_a"}).status_code == 200
        assert client.get(f"/gateway/audit/{scan_id}", headers={"Authorization": "Bearer tok_a"}).status_code == 200

        # User B is denied access to User A's scan
        assert client.get(f"/gateway/status/{scan_id}", headers={"Authorization": "Bearer tok_b"}).status_code == 403
        assert client.get(f"/gateway/result/{scan_id}", headers={"Authorization": "Bearer tok_b"}).status_code == 403
        assert client.get(f"/gateway/audit/{scan_id}", headers={"Authorization": "Bearer tok_b"}).status_code == 403

        # Analyst can access User A's scan
        assert client.get(f"/gateway/status/{scan_id}", headers={"Authorization": "Bearer tok_analyst"}).status_code == 200


@pytest.mark.asyncio
async def test_gateway_audit_failure_rolls_back_saved_scan(monkeypatch, tmp_path):
    import gateway

    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.setenv("API_KEY", "prod_secret_key")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'gw_rollback.db'}")

    mem_scan_repo = InMemoryScanResultRepository()
    fake_audit_repo = MagicMock()
    fake_audit_repo.record_event = AsyncMock(side_effect=RuntimeError("db connection lost"))

    with patch("gateway.get_domain_age", return_value=365), \
         patch("gateway._finalize_tier3"), \
         patch("gateway.get_scan_result_repository", return_value=mem_scan_repo), \
         patch("gateway.get_scan_audit_repository", return_value=fake_audit_repo), \
         patch.dict(os.environ, {"ML_ENABLED": "false"}):
        client = TestClient(gateway.app)
        resp = client.post(
            "/gateway/scan",
            headers={"X-API-Key": "prod_secret_key"},
            json={"sender": "alert@example.com", "body": "Urgent check", "links": []},
        )
        assert resp.status_code == 500
        assert "db connection lost" not in resp.json()["detail"]
        # Verify the orphaned scan record was rolled back from the repository
        assert await mem_scan_repo.count() == 0


# ---------------------------------------------------------------------------
# 6. Webhook header sanitization & email/incident regressions
# ---------------------------------------------------------------------------

def test_webhook_header_sanitization_blocks_crlf_and_reserved():
    with pytest.raises(ValueError, match="control characters"):
        sanitize_webhook_headers({"X-Custom": "ok\r\nX-Injected: evil"})

    with pytest.raises(ValueError, match="reserved"):
        sanitize_webhook_headers({"Authorization": "Bearer stolen"})

    with pytest.raises(ValueError, match="reserved"):
        sanitize_webhook_headers({"X-ZeroPhish-Signature": "forged"})

    clean = sanitize_webhook_headers({"X-Team-Id": "secops"})
    assert clean == {"X-Team-Id": "secops"}

    with pytest.raises(Exception):
        WebhookSubscriptionCreate(
            url="https://hooks.example.com/ingest",
            events=[WebhookEventType.SCAN_COMPLETE],
            headers={"Host": "evil.internal"},
        )


@pytest.mark.asyncio
async def test_dmarc_pct_out_of_range_penalized():
    class _Txt:
        def __init__(self, text: str):
            self._text = text

        def to_text(self) -> str:
            return f'"{self._text}"'

    def _mock_resolve(domain, rdtype, lifetime=5):
        if domain == "example.com":
            return [_Txt("v=spf1 -all")]
        if domain == "_dmarc.example.com":
            return [_Txt("v=DMARC1; p=reject; pct=150; rua=mailto:d@example.com")]
        raise Exception("NXDOMAIN")

    with patch("dns.resolver.resolve", side_effect=_mock_resolve):
        res = await DnsValidator.validate("example.com")
    assert res.dmarc_policy == "reject"
    assert res.dmarc_pct == 100
    assert res.score_penalty >= PENALTY_WEAK_DMARC


def test_email_parser_caps_excessive_mime_parts():
    msg = email.message.EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "rcpt@example.com"
    msg["Subject"] = "Multipart test"
    msg.set_content("Hello")
    for idx in range(MAX_MIME_PARTS + 15):
        msg.add_attachment(f"part-{idx}".encode(), maintype="text", subtype="plain", filename=f"f{idx}.txt")

    with pytest.raises(ValueError, match="limit"):
        EmlParser.parse(msg.as_bytes())


# ---------------------------------------------------------------------------
# 7. Independent review: SSRF blocking, non-mutating request, DNS rebinding, JWKS rotation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pinned_ssrf_blocks_prohibited_ip_without_connecting_and_preserves_request_url(monkeypatch):
    from security.middleware import SSRFBlockedError

    # 1. Hostname resolving to loopback / IPv4-mapped / Teredo must raise SSRFBlockedError
    #    and never invoke the underlying transport.
    called = False

    async def fail_if_called(self, request):
        nonlocal called
        called = True
        return httpx.Response(200, request=request)

    transport = PinnedSSRFTransport(allow_http=False)
    for bad_ip in ("127.0.0.1", "::ffff:127.0.0.1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "169.254.169.254"):
        monkeypatch.setattr(
            "security.middleware.socket.getaddrinfo",
            lambda host, port, *args, _ip=bad_ip, **kwargs: [
                (10 if ":" in _ip else 2, 1, 6, "", (_ip, port)),
            ],
        )
        with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", fail_if_called):
            async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
                with pytest.raises(SSRFBlockedError):
                    await client.get("https://evil-rebind.example.com/hook")
        assert called is False

    # 2. Valid public IP pins transport request without mutating caller's resp.request.url
    monkeypatch.setattr(
        "security.middleware.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    captured = {}

    async def capture_handle(self, request):
        captured["url"] = str(request.url)
        captured["host"] = request.headers.get("host")
        captured["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, request=request)

    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", capture_handle):
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            resp = await client.get("https://example.com/webhook")
            assert resp.status_code == 200
            assert str(resp.request.url) == "https://example.com/webhook"

    assert captured["url"] == "https://93.184.216.34/webhook"
    assert captured["host"] == "example.com"
    assert captured["sni"] == "example.com"

    # 3. DNS rebinding between consecutive calls is blocked on the second call
    monkeypatch.setattr(
        "security.middleware.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(2, 1, 6, "", ("10.0.0.5", port))],
    )
    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", fail_if_called):
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            with pytest.raises(SSRFBlockedError):
                await client.get("https://example.com/webhook")
    assert called is False


def test_clerk_jwks_kid_selection_and_key_rotation(monkeypatch):
    from jwt import PyJWKClientError

    priv1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub1 = priv1.public_key()
    pub2 = priv2.public_key()

    now = int(time.time())
    tok_k1 = jwt.encode(
        {"sub": "user_k1", "exp": now + 300, "iat": now, "iss": "https://clerk.example.com"},
        priv1,
        algorithm="RS256",
        headers={"kid": "key-1"},
    )
    tok_k2 = jwt.encode(
        {"sub": "user_k2", "exp": now + 300, "iat": now, "iss": "https://clerk.example.com"},
        priv2,
        algorithm="RS256",
        headers={"kid": "key-2"},
    )
    tok_unknown = jwt.encode(
        {"sub": "user_bad", "exp": now + 300, "iat": now, "iss": "https://clerk.example.com"},
        priv2,
        algorithm="RS256",
        headers={"kid": "key-unknown"},
    )

    class FakeJWKClient:
        def __init__(self, url, **kwargs):
            # Initial set only knows key-1; refreshed set knows key-1 and key-2
            self.rotated = len(created_clients) > 0
            created_clients.append(self)

        def get_signing_key_from_jwt(self, token):
            kid = jwt.get_unverified_header(token).get("kid")
            if kid == "key-1":
                return type("K", (), {"key": pub1})()
            if kid == "key-2" and self.rotated:
                return type("K", (), {"key": pub2})()
            raise PyJWKClientError(f"Unknown kid: {kid}")

    created_clients = []
    monkeypatch.setenv("ZEROPHISH_ENV", "production")
    monkeypatch.delenv("CLERK_JWT_KEY", raising=False)
    monkeypatch.setenv("CLERK_JWKS_URL", "https://clerk.example.com/.well-known/jwks.json")
    monkeypatch.setenv("CLERK_ISSUER", "https://clerk.example.com")
    ClerkTokenVerifier.reset_config()

    try:
        with patch("auth.clerk.PyJWKClient", FakeJWKClient):
            ClerkTokenVerifier.validate_production_config()
            c1 = ClerkTokenVerifier.verify_token(tok_k1)
            assert c1["sub"] == "user_k1"
            assert len(created_clients) == 1

            # key-2 triggers cache refresh (rotation) and succeeds
            c2 = ClerkTokenVerifier.verify_token(tok_k2)
            assert c2["sub"] == "user_k2"
            assert len(created_clients) == 2

            # unknown kid fails closed even after refresh
            with pytest.raises(ClerkVerificationError):
                ClerkTokenVerifier.verify_token(tok_unknown)
    finally:
        ClerkTokenVerifier.reset_config()
