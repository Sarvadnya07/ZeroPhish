const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\bsk-[A-Za-z0-9_\-]{10,}\b/g, "[REDACTED_KEY]"],
  [/\bAIza[0-9A-Za-z_\-]{15,}\b/g, "[REDACTED_KEY]"],
  [/\bgsk_[A-Za-z0-9_\-]{15,}\b/g, "[REDACTED_KEY]"],
  [/\bghp_[A-Za-z0-9]{15,}\b/g, "[REDACTED_TOKEN]"],
  [/\bxox[baprs]-[A-Za-z0-9\-]+\b/g, "[REDACTED_TOKEN]"],
  [/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED_TOKEN]"],
  [
    /((?:x-)?api[_-]?key|authorization|secret|password|token)\s*([:=])\s*(['"]?)[^\s'",;}\]]+\3/gi,
    "$1$2[REDACTED]",
  ],
];

/**
 * Scrub API keys, bearer tokens, and secret assignments from diagnostic text.
 */
export function redactSecrets(text: string): string {
  if (!text) return "";
  let out = String(text);
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

/**
 * Recursively redact sensitive strings inside diagnostic objects/arrays without mutating input.
 */
export function redactDiagnosticObject<T>(input: T): T {
  if (typeof input === "string") {
    return redactSecrets(input) as unknown as T;
  }
  if (Array.isArray(input)) {
    return input.map((item) => redactDiagnosticObject(item)) as unknown as T;
  }
  if (input !== null && typeof input === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (/^(api[_-]?key|secret|password|authorization|token)$/i.test(k) && typeof v === "string" && v.length > 0) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactDiagnosticObject(v);
      }
    }
    return out as T;
  }
  return input;
}
