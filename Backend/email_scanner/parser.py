"""
Enhanced Email Scanner — .eml parsing, SPF/DKIM/DMARC validation,
attachment triage, recursive link extraction.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import logging
import os
import re
from email import message_from_bytes
from email.message import Message
from typing import List, Optional, Tuple, Dict

from pydantic import BaseModel, Field, field_validator

from .attachment_sandbox import AttachmentSandbox, RiskLevel

logger = logging.getLogger(__name__)


# ---------- Models ----------
class HeaderAuthResult(BaseModel):
    """Parsed authentication results from email headers."""
    spf: str = Field(default="unknown", description="SPF result: pass/fail/softfail/neutral/unknown")
    dkim: str = Field(default="unknown", description="DKIM result: pass/fail/none/unknown")
    dmarc: str = Field(default="unknown", description="DMARC result: pass/fail/none/unknown")
    spf_domain: Optional[str] = None
    dkim_selector: Optional[str] = None
    dmarc_policy: Optional[str] = None  # published policy
    score_penalty: int = Field(default=0, ge=0, le=40, description="Added to Tier 2 score")


class AttachmentInfo(BaseModel):
    """Information about an email attachment."""
    filename: str = Field(..., min_length=1)
    content_type: str
    size_bytes: int = Field(..., ge=0)
    sha256: str = Field(..., min_length=64, max_length=64)
    is_executable: bool = False
    is_archive: bool = False
    is_document: bool = False
    risk_level: RiskLevel = RiskLevel.SAFE
    risk_reason: Optional[str] = None


class EmlParseResult(BaseModel):
    """Parsed email structure and analysis results."""
    subject: str = ""
    sender: str = ""
    recipients: List[str] = Field(default_factory=list)
    body_text: str = ""
    body_html: str = ""
    links: List[str] = Field(default_factory=list)
    attachments: List[AttachmentInfo] = Field(default_factory=list)
    headers_raw: Dict[str, str] = Field(default_factory=dict)
    auth_results: HeaderAuthResult = Field(default_factory=HeaderAuthResult)
    message_id: Optional[str] = None
    date: Optional[str] = None


# ---------- Constants ----------
EXECUTABLE_EXTS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".scr", ".pif", ".com", ".msi", ".dll", ".hta", ".jar"
}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".cab"}
DOCUMENT_EXTS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".odt"}
LINK_RE = re.compile(r'https?://[^\s\'"<>]+', re.IGNORECASE)
HTML_LINK_RE = re.compile(r'href=["\']?(https?://[^"\'\s>]+)', re.IGNORECASE)
SHORTENERS_RE = re.compile(
    r"https?://(bit\.ly|tinyurl\.com|t\.co|ow\.ly|goo\.gl|is\.gd|buff\.ly)/",
    re.IGNORECASE,
)
MAX_LINKS = 200
MAX_MIME_PARTS = 100
MAX_ATTACHMENTS = 20
MAX_ATTACHMENT_BYTES = 10_000_000
MAX_TOTAL_DECODED_BYTES = 10_000_000
MAX_BODY_TEXT_BYTES = 1_000_000

# RTLO characters (Right-to-Left Override)
RTLO_CHARS = {"\u202e", "\u202b", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069"}


class EmlParser:
    """Parse raw .eml bytes into structured result with security analysis."""

    @staticmethod
    def parse(raw: bytes) -> EmlParseResult:
        """
        Parse a raw email (RFC 5322) into a structured result.

        Args:
            raw: Raw bytes of the email (EML format).

        Returns:
            EmlParseResult containing all extracted fields and analyses.

        Raises:
            ValueError: If the email cannot be parsed.
        """
        try:
            msg: Message = message_from_bytes(raw, policy=email.policy.default)
        except Exception as e:
            logger.error("Failed to parse .eml: %s", e)
            raise ValueError(f"Could not parse .eml: {e}")

        # Extract basic headers
        subject = str(msg.get("Subject", "")).strip()
        sender = str(msg.get("From", "")).strip()
        recipients = [str(r).strip() for r in (msg.get_all("To") or []) if r]
        message_id = str(msg.get("Message-ID", "")).strip() or None
        date = str(msg.get("Date", "")).strip() or None

        # Walk parts
        body_text, body_html, attachments = EmlParser._walk_parts(msg)

        # Extract and deduplicate links
        links = EmlParser._extract_links(body_text, body_html)

        # Raw headers
        headers_raw = {k: str(v) for k, v in msg.items()}

        # Authentication results from headers
        auth = EmlParser._parse_auth_results(msg)

        return EmlParseResult(
            subject=subject,
            sender=sender,
            recipients=recipients,
            body_text=body_text,
            body_html=body_html,
            links=links,
            attachments=attachments,
            headers_raw=headers_raw,
            auth_results=auth,
            message_id=message_id,
            date=date,
        )

    @staticmethod
    def _walk_parts(msg: Message) -> Tuple[str, str, List[AttachmentInfo]]:
        """Walk through MIME parts to extract body and attachments within strict resource bounds."""
        body_text = ""
        body_html = ""
        attachments: List[AttachmentInfo] = []
        part_count = 0
        total_decoded_bytes = 0

        def _decode_bounded(part: Message, max_bytes: int) -> bytes:
            raw_payload = part.get_payload(decode=False)
            if isinstance(raw_payload, (str, bytes)):
                # Quick pre-check on encoded payload size (base64 is ~4/3x, so > 2*max_bytes is definitely oversized)
                if len(raw_payload) > max_bytes * 2 + 4096:
                    raise ValueError(f"MIME part exceeds maximum allowed size ({max_bytes} bytes)")
            decoded = part.get_payload(decode=True)
            if decoded is None:
                return b""
            if isinstance(decoded, str):
                decoded_bytes = decoded.encode("utf-8", errors="ignore")
            elif isinstance(decoded, (bytes, bytearray, memoryview)):
                decoded_bytes = bytes(decoded)
            else:
                decoded_bytes = str(decoded).encode("utf-8", errors="ignore")
            if len(decoded_bytes) > max_bytes:
                raise ValueError(f"Decoded MIME part exceeds maximum allowed size ({max_bytes} bytes)")
            return decoded_bytes

        for part in msg.walk():
            part_count += 1
            if part_count > MAX_MIME_PARTS:
                raise ValueError(f"Email exceeds maximum MIME part limit ({MAX_MIME_PARTS})")

            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", "")).lower()
            filename = part.get_filename()

            if filename or "attachment" in content_disposition:
                if len(attachments) >= MAX_ATTACHMENTS:
                    raise ValueError(f"Email exceeds maximum attachment limit ({MAX_ATTACHMENTS})")
                remaining_budget = MAX_TOTAL_DECODED_BYTES - total_decoded_bytes
                if remaining_budget <= 0:
                    raise ValueError(
                        f"Email exceeds aggregate decoded size limit ({MAX_TOTAL_DECODED_BYTES} bytes)"
                    )
                resolved_filename = filename or "unnamed_attachment"
                payload = _decode_bounded(part, min(MAX_ATTACHMENT_BYTES, remaining_budget))
                total_decoded_bytes += len(payload)
                attachments.append(EmlParser._analyse_attachment(resolved_filename, content_type, payload))
                continue

            if content_type == "text/plain" and not body_text:
                try:
                    remaining_budget = min(MAX_BODY_TEXT_BYTES, MAX_TOTAL_DECODED_BYTES - total_decoded_bytes)
                    if remaining_budget > 0:
                        payload = _decode_bounded(part, remaining_budget)
                        total_decoded_bytes += len(payload)
                        charset = part.get_content_charset() or "utf-8"
                        body_text = payload.decode(charset, errors="replace")
                except ValueError:
                    raise
                except Exception as e:
                    logger.debug("Could not decode text/plain part: %s", e)

            elif content_type == "text/html" and not body_html:
                try:
                    remaining_budget = min(MAX_BODY_TEXT_BYTES, MAX_TOTAL_DECODED_BYTES - total_decoded_bytes)
                    if remaining_budget > 0:
                        payload = _decode_bounded(part, remaining_budget)
                        total_decoded_bytes += len(payload)
                        charset = part.get_content_charset() or "utf-8"
                        body_html = payload.decode(charset, errors="replace")
                except ValueError:
                    raise
                except Exception as e:
                    logger.debug("Could not decode text/html part: %s", e)

        return body_text, body_html, attachments

    @staticmethod
    def _analyse_attachment(filename: str, content_type: str, data: bytes) -> AttachmentInfo:
        """Perform static analysis on a single attachment using AttachmentSandbox."""
        # If data is empty, treat as safe but warn
        if not data:
            logger.warning("Empty attachment: %s", filename)
            return AttachmentInfo(
                filename=filename,
                content_type=content_type,
                size_bytes=0,
                sha256=hashlib.sha256(b"").hexdigest(),
                is_executable=False,
                is_archive=False,
                is_document=False,
                risk_level=RiskLevel.SAFE,
                risk_reason="Empty file",
            )

        # Use the sandbox for full analysis
        report = AttachmentSandbox.analyse(filename, data)

        ext = os.path.splitext(filename.lower())[1]
        ct_lower = (content_type or "").lower()

        is_exec_mime = any(m in ct_lower for m in ("x-msdownload", "x-executable", "x-dosexec"))
        is_exec_ext = ext in EXECUTABLE_EXTS or any(filename.lower().endswith(e) for e in EXECUTABLE_EXTS)
        has_rtlo = any(c in filename for c in RTLO_CHARS)

        is_arch = ext in ARCHIVE_EXTS or "zip" in ct_lower or "tar" in ct_lower or "compressed" in ct_lower
        is_doc = ext in DOCUMENT_EXTS or "document" in ct_lower or "openxmlformats" in ct_lower or "msword" in ct_lower or "pdf" in ct_lower

        is_exec = is_exec_ext or is_exec_mime or (has_rtlo and any(e.lstrip(".") in filename.lower() for e in EXECUTABLE_EXTS)) or (
            report.risk_level == RiskLevel.DANGEROUS and "Executable binary" in " ".join(report.risk_reasons)
        )

        reasons = list(report.risk_reasons) if report.risk_reasons else []
        if is_exec or has_rtlo or is_exec_mime:
            risk = RiskLevel.DANGEROUS
            if is_exec and not any("Executable" in r or "Dangerous" in r for r in reasons):
                reasons.append("Executable file or MIME type detected")
            if has_rtlo and not any("RTLO" in r for r in reasons):
                reasons.append("Right-to-Left Override (RTLO) detected in filename")
        elif is_arch or is_doc:
            risk = RiskLevel.SUSPICIOUS
            if is_arch and not any("Archive" in r for r in reasons):
                reasons.append("Archive attachment flagged as suspicious")
            if is_doc and not any("Document" in r for r in reasons):
                reasons.append("Office/Document attachment flagged for inspection")
        else:
            risk = report.risk_level

        return AttachmentInfo(
            filename=filename,
            content_type=content_type,
            size_bytes=len(data),
            sha256=report.sha256,
            is_executable=is_exec,
            is_archive=is_arch,
            is_document=is_doc,
            risk_level=risk,
            risk_reason="; ".join(reasons) if reasons else None,
        )

    @staticmethod
    def _extract_links(text: str, html: str) -> List[str]:
        """Extract deduplicated URLs from plain text and HTML bodies."""
        seen: set = set()
        links: List[str] = []

        def add_link(url: str) -> None:
            url = url.rstrip(".,;)>\"'")
            if url not in seen:
                seen.add(url)
                links.append(url)

        # Extract from plain text
        for m in LINK_RE.finditer(text):
            add_link(m.group(0))

        # Extract from HTML href attributes
        for m in HTML_LINK_RE.finditer(html):
            add_link(m.group(1))

        # Flag shorteners for scoring
        shortener_tags = []
        for link in links:
            if SHORTENERS_RE.match(link):
                shortener_tags.append(f"[SHORTENER:{link}]")
        links.extend(shortener_tags)

        return links[:MAX_LINKS]

    @staticmethod
    def _parse_auth_results(msg: Message) -> HeaderAuthResult:
        """
        Parse the Authentication-Results header for SPF/DKIM/DMARC verdicts.
        Falls back to Received-SPF for SPF if needed.
        """
        ar = str(msg.get("Authentication-Results", "")).lower()
        rcv_spf = str(msg.get("Received-SPF", "")).lower()

        def extract(header: str, proto: str) -> str:
            pat = re.search(rf"{proto}=(\w+)", header)
            return pat.group(1) if pat else "unknown"

        spf = extract(ar, "spf") if "spf=" in ar else extract(rcv_spf, "")
        if spf == "unknown" and rcv_spf:
            # Try simple match from Received-SPF
            m = re.match(r"(\w+)", rcv_spf)
            spf = m.group(1) if m else "unknown"

        dkim = extract(ar, "dkim")
        dmarc = extract(ar, "dmarc")

        # DKIM selector
        sel_m = re.search(r"header\.s=(\S+)", ar)
        dkim_selector = sel_m.group(1) if sel_m else None

        # DMARC policy from header
        pol_m = re.search(r"dmarc=\w+\s+.*?policy\.published=(\w+)", ar)
        dmarc_policy = pol_m.group(1) if pol_m else None

        # Penalty scoring
        penalty = 0
        if spf in ("fail", "softfail"):
            penalty += 15
        if dkim in ("fail", "none"):
            penalty += 10
        if dmarc in ("fail", "none"):
            penalty += 15

        return HeaderAuthResult(
            spf=spf,
            dkim=dkim,
            dmarc=dmarc,
            spf_domain=None,
            dkim_selector=dkim_selector,
            dmarc_policy=dmarc_policy,
            score_penalty=penalty,
        )