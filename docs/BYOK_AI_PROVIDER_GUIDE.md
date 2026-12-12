# ZeroPhish BYOK (Bring Your Own Key) AI Provider Guide

## Overview

ZeroPhish decouples semantic phishing analysis from any single hardcoded AI vendor via a modular provider abstraction in `Backend/ai/`:

- **Supported Built-In Providers:** Google Gemini (native `google-genai`), OpenAI (native), Anthropic Claude (native Messages API), Groq, OpenRouter, DeepSeek, Mistral AI, Together AI, Fireworks AI, Cerebras, and xAI (Grok).
- **Custom OpenAI-Compatible Provider:** Supports any public HTTPS OpenAI-compatible `/models` and `/chat/completions` endpoint, protected by `PinnedSSRFTransport` and DNS pinning.
- **Deterministic Resilience:** Tier 1 heuristics, Tier 2 DistilBERT + WHOIS, and Fusion scoring always operate even if no AI key is configured or an external provider fails.

---

## API Platform Keys vs. Consumer Subscriptions

Consumer subscriptions (**ChatGPT Plus/Pro**, **Claude Pro**, **Gemini Advanced**) **cannot** be used as API keys. You must generate an API key from the respective developer platform (Google AI Studio, OpenAI Platform, Anthropic Console, Groq Console, etc.) with active API quota/billing.

---

## Security & Privacy Architecture

1. **AES-256-GCM Encryption at Rest:** Credentials are encrypted server-side using `BYOK_MASTER_KEY` (stored outside the database) with versioned key envelopes (`BYOK_KEY_VERSION` + `BYOK_PREVIOUS_KEYS` for key rotation).
2. **Zero Client Secret Exposure:** Raw API keys are never returned after saving, never logged, and never stored in browser `localStorage` or Chrome extension storage.
3. **SSRF Protection:** Custom OpenAI-compatible URLs require `https://` and block loopback, RFC1918, link-local, cloud metadata (`169.254.169.254`), NAT64/Teredo/6to4, and DNS-rebound destinations.
4. **Privacy Controls:** Per-user opt-in (`external_ai_enabled`), PII redaction (`redact_pii` masking emails, phone numbers, and bearer tokens), bounded input length (`max_input_chars`), and per-request timeouts.

---

## Troubleshooting

- **`API_KEY_INVALID` / `authentication_failed`:** Verify the key belongs to the intended developer project and has not been revoked. ZeroPhish marks invalid credentials immediately and does not retry them until replaced or re-tested.
- **`quota_exceeded`:** Check provider API billing/credits; consumer plans do not fund API usage.
- **Key Rotation:** Set `BYOK_KEY_VERSION=v2`, update `BYOK_MASTER_KEY`, add `BYOK_PREVIOUS_KEYS=v1:<old_key>`, and invoke `BYOKService.rotate_encryption_keys()`.
