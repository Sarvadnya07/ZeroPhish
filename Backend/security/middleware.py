"""
Security Middleware and Utilities for ZeroPhish

Implements input validation, sanitization, security headers, streaming ASGI
request-size enforcement, and SSRF / DNS-rebinding protections.
"""

from __future__ import annotations

import html
import ipaddress
import logging
import re
import socket
import urllib.parse
from typing import Any, Callable, Dict, Optional, Tuple

import httpx
from email_validator import EmailNotValidError, validate_email
from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

try:
    from .audit_logger import log_ssrf_blocked
except ImportError:
    from security.audit_logger import log_ssrf_blocked

logger = logging.getLogger(__name__)

# Constants
DEFAULT_MAX_SIZE = 10_000_000  # 10 MB unified gateway/email limit
MAX_EMAIL_LENGTH = 320  # RFC 5321
MAX_URL_LENGTH = 2048
MAX_LINKS_PER_REQUEST = 100
MAX_BODY_LENGTH = 100_000  # 100 KB
DEFAULT_MAX_BODY_LENGTH = 50_000  # 50 KB default sanitization truncation

# Dangerous schemes
DANGEROUS_SCHEMES = {"javascript:", "data:", "file:", "ftp:", "gopher:", "telnet:", "ws:", "wss:"}

# Reserved / non-routable subnets for SSRF protection
RESERVED_SUBNETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("2001::/32"),     # Teredo
    ipaddress.ip_network("2001:db8::/32"), # Documentation
    ipaddress.ip_network("2002::/16"),     # 6to4
    ipaddress.ip_network("64:ff9b:1::/48"),# Local-use NAT64
]


class SSRFBlockedError(httpx.RequestError):
    """Raised when an outbound HTTP request is blocked by SSRF policy."""
    pass


class _RequestTooLargeError(Exception):
    """Internal signal raised when streaming request body exceeds max_size."""
    pass


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; object-src 'none'"
        )
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        if "server" in response.headers:
            del response.headers["server"]

        return response


class RequestSizeLimitMiddleware:
    """
    Streaming ASGI middleware enforcing actual request body byte limits.

    Rejects:
    - Requests with Content-Length > max_size (HTTP 413) or invalid negative Content-Length (HTTP 400).
    - Chunked or un-lengthed streaming bodies whose cumulative bytes exceed max_size (HTTP 413),
      without buffering the entire payload in memory first.
    """

    def __init__(self, app: Any, max_size: int = DEFAULT_MAX_SIZE):
        self.app = app
        self.max_size = max_size

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # 1. Early check on Content-Length header if supplied
        headers = dict(scope.get("headers") or [])
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                cl_val = int(raw_cl.decode("ascii").strip())
                if cl_val < 0:
                    resp = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Invalid Content-Length header"},
                    )
                    await resp(scope, receive, send)
                    return
                if cl_val > self.max_size:
                    logger.warning("Request Content-Length exceeded: %d > %d", cl_val, self.max_size)
                    resp = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Request body too large"},
                    )
                    await resp(scope, receive, send)
                    return
            except (ValueError, UnicodeDecodeError):
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Malformed Content-Length header"},
                )
                await resp(scope, receive, send)
                return

        # 2. Wrap ASGI receive() to enforce actual streaming byte count (handles chunked bodies)
        bytes_received = 0
        response_started = False

        async def _counting_receive() -> Dict[str, Any]:
            nonlocal bytes_received
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"") or b""
                bytes_received += len(body)
                if bytes_received > self.max_size:
                    logger.warning(
                        "Streaming request body exceeded limit: %d > %d",
                        bytes_received,
                        self.max_size,
                    )
                    raise _RequestTooLargeError()
            return message

        async def _tracking_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _counting_receive, _tracking_send)
        except _RequestTooLargeError:
            if not response_started:
                resp = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request body too large"},
                )
                await resp(scope, receive, send)


# ---------- Validation Functions ----------
def sanitize_email_content(text: str, max_length: int = DEFAULT_MAX_BODY_LENGTH) -> str:
    """Sanitize email content to prevent XSS and injection attacks."""
    if not text:
        return ""
    text = text[:max_length]
    text = html.escape(text)
    text = text.replace("\x00", "")
    return text


def validate_email_address(email: str) -> bool:
    """Validate email address format using email-validator to prevent ReDoS."""
    if not email or len(email) > MAX_EMAIL_LENGTH:
        return False
    try:
        validate_email(email, check_deliverability=False)
        return True
    except EmailNotValidError:
        return False


def validate_url(url: str) -> bool:
    """Validate URL format and prevent CRLF/Injection and dangerous schemes."""
    if not url or len(url) > MAX_URL_LENGTH:
        return False

    if re.search(r"[\s\x00-\x1F\x7F]", url):
        return False

    try:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return False
        if not parsed.netloc or not parsed.hostname:
            return False
        return True
    except ValueError:
        return False


def _normalize_idn_hostname(hostname: str) -> Optional[str]:
    """Normalize hostname including Unicode IDN to lowercase ASCII punycode."""
    if not hostname:
        return None
    clean = hostname.strip().rstrip(".")
    if not clean or any(c in clean for c in (" ", "\t", "\r", "\n", "\x00", "/", "@", "\\")):
        return None
    try:
        # IPv6 literals contain colons and shouldn't go through IDNA encoding
        ipaddress.ip_address(clean)
        return clean.lower()
    except ValueError:
        pass
    try:
        ascii_host = clean.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not ascii_host or ".." in ascii_host:
        return None
    return ascii_host


def _is_ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check whether a single IP address is globally routable and not reserved/private."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return _is_ip_allowed(ip.ipv4_mapped)
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return _is_ip_allowed(ipaddress.IPv4Address(ip.packed[-4:]))
        if ip in ipaddress.ip_network("2002::/16"):
            # Extract embedded 6to4 IPv4 address (bytes 2..6)
            return _is_ip_allowed(ipaddress.IPv4Address(ip.packed[2:6]))

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    for subnet in RESERVED_SUBNETS:
        if ip in subnet:
            return False
    return True


def resolve_safe_target(
    url: str,
    allow_http: bool = False,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate a URL against SSRF and resolve its destination IP(s) once.

    Returns:
        (is_safe, pinned_ip_str, normalized_ascii_hostname)
        Callers performing outbound HTTP requests should connect to `pinned_ip_str`
        with Host/SNI set to `normalized_ascii_hostname` to eliminate DNS rebinding.
    """
    if not validate_url(url):
        return False, None, None

    parsed = urllib.parse.urlparse(url)
    if parsed.username or parsed.password:
        return False, None, None

    scheme = parsed.scheme.lower()
    if scheme == "http" and not allow_http:
        return False, None, None

    raw_hostname = parsed.hostname
    if not raw_hostname:
        return False, None, None

    hostname = _normalize_idn_hostname(raw_hostname)
    if not hostname:
        log_ssrf_blocked(raw_hostname[:100], "invalid_hostname")
        return False, None, None

    if hostname in ("localhost", "localhost.localdomain", "127.0.0.1", "0.0.0.0", "::1"):
        log_ssrf_blocked(hostname, "localhost_alias")
        return False, None, None

    try:
        ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        try:
            ip_objs.append(ipaddress.ip_address(hostname))
        except ValueError:
            try:
                raw_bytes = socket.inet_aton(hostname)
                ip_objs.append(ipaddress.IPv4Address(raw_bytes))
            except (OSError, ValueError):
                pass

            if not ip_objs:
                try:
                    addrinfo = socket.getaddrinfo(
                        hostname, None, family=socket.AF_UNSPEC, proto=socket.IPPROTO_TCP
                    )
                    for res in addrinfo:
                        sockaddr = res[4]
                        # Strip IPv6 zone IDs if present
                        ip_str = str(sockaddr[0]).split("%", 1)[0]
                        ip_objs.append(ipaddress.ip_address(ip_str))
                except socket.gaierror:
                    return False, None, None

        if not ip_objs:
            return False, None, None

        for ip in ip_objs:
            if not _is_ip_allowed(ip):
                log_ssrf_blocked(str(ip), "reserved_or_private_ip")
                return False, None, None

        return True, str(ip_objs[0]), hostname
    except Exception as e:
        logger.warning("SSRF check failed for %s: %s", hostname, e)
        return False, None, None


def is_safe_webhook_url(url: str, allow_http: bool = False) -> bool:
    """Validate destination URL to prevent SSRF attacks."""
    safe, _, _ = resolve_safe_target(url, allow_http=allow_http)
    return safe


def is_safe_url(url: str, allow_http: bool = False) -> bool:
    """Alias for is_safe_webhook_url for general SSRF checks."""
    return is_safe_webhook_url(url, allow_http=allow_http)


class PinnedSSRFTransport(httpx.AsyncHTTPTransport):
    """
    HTTPX async transport that prevents DNS rebinding (TOCTOU) by resolving and
    validating the target IP once per request, pinning the socket connection to
    that validated IP, and preserving Host header + TLS SNI verification.
    """

    def __init__(self, allow_http: bool = False, **kwargs: Any) -> None:
        # Disable keepalive socket reuse across hosts by default so IP-pinned
        # requests never coalesce connections across distinct SNI hostnames or stale DNS.
        kwargs.setdefault("limits", httpx.Limits(max_keepalive_connections=0))
        super().__init__(**kwargs)
        self.allow_http = allow_http

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        target_url = str(request.url)
        safe, pinned_ip, orig_host = resolve_safe_target(target_url, allow_http=self.allow_http)
        if not safe or not pinned_ip or not orig_host:
            raise SSRFBlockedError(
                "SSRF blocked request to prohibited or unresolvable destination",
                request=request,
            )

        headers = request.headers.copy()
        if "host" not in {k.lower() for k in headers.keys()}:
            port = request.url.port
            if port and not ((request.url.scheme == "http" and port == 80) or (request.url.scheme == "https" and port == 443)):
                host_header = f"[{orig_host}]:{port}" if ":" in orig_host else f"{orig_host}:{port}"
            else:
                host_header = f"[{orig_host}]" if ":" in orig_host else orig_host
            headers["Host"] = host_header

        extensions = dict(request.extensions)
        if request.url.scheme == "https":
            extensions["sni_hostname"] = orig_host

        # Rewrite target host on a separate Request to the validated pinned IP (no second DNS lookup)
        try:
            ip_obj = ipaddress.ip_address(pinned_ip)
            pinned_host = f"[{pinned_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else pinned_ip
        except ValueError:
            pinned_host = pinned_ip

        pinned_request = httpx.Request(
            method=request.method,
            url=request.url.copy_with(host=pinned_host),
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )

        response = await super().handle_async_request(pinned_request)
        response.request = request
        return response


def sanitize_log_message(message: str) -> str:
    """Sanitize log messages to prevent log injection."""
    if not message:
        return ""
    message = message.replace("\n", " ").replace("\r", " ")
    if len(message) > 500:
        message = message[:497] + "..."
    return message


def get_generic_error_message(status_code: int) -> str:
    """Get generic error message for client (hide internal details)."""
    error_messages = {
        400: "Invalid request",
        401: "Authentication required",
        403: "Access denied",
        404: "Resource not found",
        413: "Request too large",
        429: "Too many requests",
        500: "Internal server error",
        503: "Service temporarily unavailable",
    }
    return error_messages.get(status_code, "An error occurred")


class ValidationResult(dict):
    """Dual-access validation result supporting dict subscription and tuple unpacking."""

    def __iter__(self):
        return iter((self["valid"], self["errors"]))


class InputValidator:
    """Validate and sanitize request inputs."""

    @staticmethod
    def validate_scan_request(
        sender: str, body: str, links: list, subject: Optional[str] = None
    ) -> ValidationResult:
        errors = []

        if not validate_email_address(sender):
            errors.append("Invalid sender email format")

        if not body:
            errors.append("Email body is required")
        elif len(body) > MAX_BODY_LENGTH:
            errors.append(f"Email body too large (max {MAX_BODY_LENGTH} chars)")

        if links:
            if len(links) > MAX_LINKS_PER_REQUEST:
                errors.append(f"Too many links (max {MAX_LINKS_PER_REQUEST})")
            for link in links[:MAX_LINKS_PER_REQUEST]:
                if isinstance(link, str) and len(link) > MAX_URL_LENGTH:
                    errors.append(f"Link too long: {link[:50]}...")
                    break
                if not validate_url(link):
                    errors.append("Invalid URL format in links")

        if subject and len(subject) > 500:
            errors.append("Subject too long (max 500 chars)")

        return ValidationResult({"valid": len(errors) == 0, "errors": errors})
