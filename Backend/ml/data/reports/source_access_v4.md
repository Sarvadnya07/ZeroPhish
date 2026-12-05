# Threat Feed Real‑Access Forensic Audit

**Timestamp:** 2026-12-05T12:57:55.470255+00:00
**Overall Classification:** `D. ONLY SAMPLE/FIXTURE ACCESS AVAILABLE`

## Source Access Matrix

| Source | Status | Mode | Auth | Records | Domains | Bytes | License | Notes |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| **Tranco Top 1M** | `SAMPLE_ONLY` | `SAMPLE` | False | 15 | 15 | 0 | MIT License | Offline test mode with curated samples. |
| **OpenPhish Community Feed** | `SAMPLE_ONLY` | `SAMPLE` | False | 10 | 10 | 0 | Open Data / Research Terms | Offline test mode. |
| **PhishTank Verified** | `SAMPLE_ONLY` | `SAMPLE` | True | 10 | 10 | 0 | Community API Terms | Offline test mode. |
| **Cloud & CDN Assets** | `SAMPLE_ONLY` | `SAMPLE` | False | 10 | 8 | 0 | Public Metadata | Manually curated hard‑negatives. No live feed. |
| **ZeroPhish Adversarial Red Team Corpus** | `FIXTURE_ONLY` | `FIXTURE` | False | 10 | 10 | 0 | Proprietary Internal | Synthetic evasion test suite. |

## Blockers & Remediation

| Source | Blocker | Action |
| :--- | :--- | :--- |
| **Cloud & CDN Assets** | No automated bulk feed for SaaS/CDN URLs | Implement crawler for public IP ranges (AWS, Cloudflare). |
