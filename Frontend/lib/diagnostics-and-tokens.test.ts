import { describe, it, expect } from "vitest";
import { redactDiagnosticObject, redactSecrets } from "./diagnostics";
import { BRAND_TOKENS, normalizeVerdictKey, SURFACE_TOKENS, VERDICT_TOKENS } from "./design-tokens";

describe("diagnostics redaction", () => {
  it("redacts API keys, bearer tokens, and secret assignments", () => {
    const raw =
      "Provider failed for key sk-abc1234567890XYZ, gemini AIzaSyAbCdEfGhIjKlMnOpQr, groq gsk_1234567890abcdef1234, Bearer eyJhbGciOi.payload.sig, api_key=mysecretvalue";
    const scrubbed = redactSecrets(raw);

    expect(scrubbed).not.toContain("sk-abc1234567890XYZ");
    expect(scrubbed).not.toContain("AIzaSyAbCdEfGhIjKlMnOpQr");
    expect(scrubbed).not.toContain("gsk_1234567890abcdef1234");
    expect(scrubbed).not.toContain("eyJhbGciOi.payload.sig");
    expect(scrubbed).not.toContain("mysecretvalue");
    expect(scrubbed).toContain("[REDACTED_KEY]");
    expect(scrubbed).toContain("Bearer [REDACTED_TOKEN]");
    expect(scrubbed).toContain("api_key=[REDACTED]");
  });

  it("deeply redacts nested diagnostic objects without mutating the source", () => {
    const input = {
      scan_id: "s-1",
      nested: {
        api_key: "supersecret",
        note: "failed with sk-test9999999999",
      },
    };
    const out = redactDiagnosticObject(input);
    expect(out.nested.api_key).toBe("[REDACTED]");
    expect(out.nested.note).toBe("failed with [REDACTED_KEY]");
    expect(input.nested.api_key).toBe("supersecret");
  });
});

describe("Stitch design tokens and verdict normalization", () => {
  it("matches extracted Stitch palette values", () => {
    expect(BRAND_TOKENS.cyan).toBe("#22D3EE");
    expect(BRAND_TOKENS.blue).toBe("#3B82F6");
    expect(BRAND_TOKENS.subtitle).toBe("Email Security Workspace");
    expect(SURFACE_TOKENS.dark.bg).toBe("#0B1120");
    expect(VERDICT_TOKENS.SAFE.hex).toBe("#34D399");
    expect(VERDICT_TOKENS.SUSPICIOUS.hex).toBe("#FBBF24");
    expect(VERDICT_TOKENS.CRITICAL.hex).toBe("#F87171");
    expect(VERDICT_TOKENS.UNKNOWN.hex).toBe("#94A3B8");
  });

  it("never normalizes UNKNOWN or missing verdicts to SAFE or SUSPICIOUS", () => {
    expect(normalizeVerdictKey("UNKNOWN")).toBe("UNKNOWN");
    expect(normalizeVerdictKey("")).toBe("UNKNOWN");
    expect(normalizeVerdictKey(null)).toBe("UNKNOWN");
    expect(normalizeVerdictKey("WEIRD_VALUE")).toBe("UNKNOWN");
    expect(normalizeVerdictKey("PENDING")).toBe("UNKNOWN");
    expect(normalizeVerdictKey("PENDING", { allowNotScanned: true })).toBe("NOT_SCANNED");
    expect(normalizeVerdictKey("SAFE")).toBe("SAFE");
    expect(normalizeVerdictKey("SUSPICIOUS")).toBe("SUSPICIOUS");
    expect(normalizeVerdictKey("CRITICAL")).toBe("CRITICAL");
  });
});
