# ZeroPhish Security Assessment

**Assessment Date:** Current release branch state (`release/production-remediation`)  
**Automated Gate Status:** `34 PASS / 0 FAIL / 0 WARN / 1 SKIPPED (Semgrep) / 3 MANUAL`

---

## 1. Threat Controls & Verification Summary

| Security Domain | Controls Implemented & Verified | Test / Tool Evidence |
|---|---|---|
| **Authentication & JWTs** | Asymmetric RSA/ECDSA verification required in production (`validate_production_config`); rejects `alg=none`, `HS256`, empty sigs, expired, and mismatched `aud`; blocks `ZEROPHISH_TEST_AUTH` in prod. Unified `ZEROPHISH_ENV` / `ENV` resolver. | [test_security_hardening_regressions.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/tests/test_security_hardening_regressions.py), [clerk.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/auth/clerk.py) |
| **CSRF Protection** | Strict `(scheme, host, port)` parsing checks on cookie-authenticated mutations; rejects missing `Origin` + `Referer` and `localhost` substring bypasses. | [middleware.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/auth/middleware.py) |
| **Route Authorization & Tenant Isolation** | Constant-time `X-API-Key` or Clerk JWT for `/gateway/scan`; owner checks on status/result/audit/Tier1 SSE & reports; operational role on `/metrics`, `/cache/stats`, `/gateway/circuit/status`; admin role on `/cache/clear` & POST-only `/gateway/circuit/reset`. | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| **SSRF & Transport Hardening** | DNS resolution pinning via `PinnedSSRFTransport`, IDN normalization, blocking NAT64, 6to4, Teredo, loopback, link-local, and RFC1918 targets across webhooks, WHOIS HTTP redirects, and dashboard notifications. | [security/middleware.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/security/middleware.py) |
| **Input & Parser Limits** | Streaming byte-counting `RequestSizeLimitMiddleware`; webhook header CRLF & reserved header filtering; MIME recursion/count limits (`MAX_MIME_PARTS=100`, `MAX_ATTACHMENTS=20`, 10 MB attachment ceiling). | [email_scanner/parser.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/email_scanner/parser.py), [webhooks/models.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/webhooks/models.py) |
| **Frontend & Extension AppSec** | Next.js production CSP removes `'unsafe-eval'` and localhost origins; authenticated SSE fetch streaming replaces queryless `EventSource`; extension uses `optional_host_permissions`, Bearer headers, and scheme rejection (`chrome://`, `about:`). | [next.config.mjs](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Frontend/next.config.mjs), [sentinel-panel.tsx](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Frontend/components/sentinel/sentinel-panel.tsx), [manifest.json](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/extension/manifest.json) |
| **Secret & Supply Chain Hygiene** | Gitleaks scans `0` leaks across working tree and 200 commits (`.gitleaksignore` covers verified test-only fixtures); `pip-audit` reports `0` Python vulnerabilities; `pnpm audit --audit-level=high` reports `0` advisories. | `gitleaks`, `pip-audit`, `pnpm audit` |

---

## 2. Route Authorization Policy Matrix (Implemented)

| Endpoint Group | Required Policy | Implementation |
|---|---|---|
| `GET /health`, `GET /ready` | Public, minimal JSON (`worker_id` omitted in production) | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| `POST /gateway/scan` | Authenticated (`verify_gateway_caller`: `X-API-Key` or Clerk JWT); stores `owner_id` | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| `GET /gateway/status/{id}`, `/gateway/result/{id}`, `/gateway/audit/{id}` | Authenticated + owner match or admin (`_authorize_scan_access`) | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| `/cache/stats`, `/metrics`, `/gateway/circuit/status` | `verify_operational_caller` | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| `POST /cache/clear`, `POST /gateway/circuit/reset` | `verify_admin_caller` (`GET /gateway/circuit/reset` removed) | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |
| `/tier1/latest`, `/tier1/report`, `/tier1/stream` | Authenticated + owner/tenant scoped | [gateway.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway.py) |

---

## 3. Residual Risks & Required Manual Actions

1. **Gemini API Key Rotation (MANUAL):** Revoke and rotate any historical Google AI Studio development keys before production deployment.
2. **GitHub Branch Protection & Secret Scanning (MANUAL):** Enable PR review enforcement, required CI status checks on `main`, GitHub Secret Scanning, and Push Protection in repository settings.
3. **Local Environment Coverage Boundaries (UNVERIFIED AT RUNTIME LOCALLY):**
   - `Semgrep` binary not installed locally (`CodeQL` configured in `.github/workflows/codeql.yml`).
   - Live Redis (`TEST_REAL_REDIS_URL`) unavailable locally (2 Redis integration tests skipped in pytest).
   - Live PostgreSQL runtime and Docker daemon container builds not executed locally (PostgreSQL driver `psycopg2-binary==2.9.13` installed and Alembic checked against SQLite).
