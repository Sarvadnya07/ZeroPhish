/**
 * Pure, runtime-agnostic helper utilities for the ZeroPhish Chrome extension.
 * Shared between sidepanel.js and automated Node/Vitest tests.
 */

export const VERDICT_ALIASES = Object.freeze({
  SAFE: 'SAFE',
  SPAM: 'SUSPICIOUS',
  PHISHING: 'CRITICAL',
  SUSPICIOUS: 'SUSPICIOUS',
  CRITICAL: 'CRITICAL',
  UNKNOWN: 'UNKNOWN',
  ERROR: 'ERROR',
  OFFLINE: 'OFFLINE',
  PENDING: 'PENDING',
  IDLE: 'PENDING',
  NOT_SCANNED: 'PENDING',
});

const SECRET_PATTERNS = [
  [/\bsk-[A-Za-z0-9_\-]{10,}\b/g, '[REDACTED_KEY]'],
  [/\bAIza[0-9A-Za-z_\-]{15,}\b/g, '[REDACTED_KEY]'],
  [/\bgsk_[A-Za-z0-9_\-]{15,}\b/g, '[REDACTED_KEY]'],
  [/\bghp_[A-Za-z0-9]{15,}\b/g, '[REDACTED_TOKEN]'],
  [/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED_TOKEN]'],
  [/((?:x-)?api[_-]?key|authorization|secret|password|token)\s*([:=])\s*(['"]?)[^\s'",;}\]]+\3/gi, '$1$2[REDACTED]'],
];

const AI_NON_THREAT_CATEGORIES = new Set([
  'PROCESSING',
  'AI_UNAVAILABLE',
  'AI_PROVIDER_ERROR',
  'AI_TIMEOUT',
  'AI_RATE_LIMITED',
  'AI_INVALID_RESPONSE',
]);

export function redactSecrets(text) {
  if (!text) return '';
  let out = String(text);
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function isScannableTabUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { allowed: false, reason: 'No active URL available on this tab.' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'Malformed tab URL cannot be scanned.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      allowed: false,
      reason: `Unsupported page scheme (${parsed.protocol.replace(':', '')}). Open an http(s) webpage or Gmail thread.`,
    };
  }
  if (!parsed.hostname) {
    return { allowed: false, reason: 'Missing hostname on tab URL.' };
  }
  return { allowed: true, url: parsed };
}

export function normalizeBaseUrl(rawUrl, fallback) {
  const candidate = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!candidate) return fallback;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return fallback;
    }
    return parsed.origin;
  } catch {
    return fallback;
  }
}

export function buildAuthHeaders(token, extra = {}) {
  const headers = { ...extra };
  if (token && String(token).trim()) {
    headers.Authorization = `Bearer ${String(token).trim()}`;
  }
  return headers;
}

export function buildWebFallbackContext(tab) {
  const check = isScannableTabUrl(tab?.url);
  if (!check.allowed) {
    throw new Error(check.reason);
  }
  const hostname = check.url.hostname.toLowerCase();
  return {
    sender: `web-session@${hostname}`,
    senderEmail: `web-session@${hostname}`,
    senderName: tab?.title || 'Web Page Session',
    subject: tab?.title || 'Web Security Scan',
    body: `Page Title: ${tab?.title || ''}\nURL: ${tab?.url || ''}`,
    links: [tab.url],
  };
}

/**
 * Resolve verdict pill state without conflating UNKNOWN, PENDING, OFFLINE, or ERROR
 * with SAFE or SUSPICIOUS. Explicit non-risk states take precedence over numeric score.
 */
export function resolveVerdictState(verdict, score) {
  const raw = String(verdict ?? '').trim().toUpperCase();
  const v = VERDICT_ALIASES[raw] || 'UNKNOWN';
  const hasNumericScore = score !== null && score !== undefined && Number.isFinite(Number(score));
  const numScore = hasNumericScore ? Number(score) : null;

  if (v === 'PENDING') {
    return { cssClass: 'pending', label: 'NOT SCANNED', range: 'READY', icon: '·' };
  }
  if (v === 'OFFLINE') {
    return { cssClass: 'offline', label: 'OFFLINE', range: 'UNAVAILABLE', icon: '⚠' };
  }
  if (v === 'ERROR') {
    return { cssClass: 'offline', label: 'ERROR', range: 'FAILED', icon: '⚠' };
  }
  if (v === 'UNKNOWN') {
    return { cssClass: 'unknown', label: 'UNKNOWN', range: 'UNRESOLVED', icon: '?' };
  }
  if (v === 'CRITICAL' || (numScore !== null && numScore >= 70)) {
    return { cssClass: 'critical', label: 'CRITICAL', range: '70-100', icon: '✕' };
  }
  if (v === 'SUSPICIOUS' || (numScore !== null && numScore >= 30)) {
    return { cssClass: 'suspicious', label: 'SUSPICIOUS', range: '30-69', icon: '!' };
  }
  if (v === 'SAFE') {
    return { cssClass: 'safe', label: 'SAFE', range: '0-29', icon: '✓' };
  }
  return { cssClass: 'unknown', label: 'UNKNOWN', range: 'UNRESOLVED', icon: '?' };
}

/**
 * Format safe, user-facing Tier 3 detail while distinguishing optional AI provider
 * failures/timeouts/unconfigured states from the authoritative Fusion threat verdict.
 */
export function formatTier3Detail(result) {
  const t3Status = String(result?.tier3_status ?? result?.tier3?.status ?? '').trim().toLowerCase();
  const t3Category = String(result?.tier3?.category ?? result?.threat_analysis?.category ?? '').trim().toUpperCase();
  const rawReason = String(result?.tier3?.reasoning ?? '');

  if (
    t3Status === 'timeout' ||
    t3Category === 'AI_TIMEOUT'
  ) {
    return 'AI explanation timed out. The risk verdict is based on the completed analysis signals.';
  }
  if (
    t3Status === 'failed' ||
    t3Status === 'unavailable' ||
    t3Status === 'skipped' ||
    AI_NON_THREAT_CATEGORIES.has(t3Category)
  ) {
    if (result?.tier3?.provider === 'disabled' || /disabled in user privacy/i.test(rawReason)) {
      return 'Optional AI explanation skipped (disabled in settings). The risk verdict is based on the completed analysis signals.';
    }
    return 'AI explanation unavailable. The risk verdict is based on the completed analysis signals.';
  }
  if (rawReason) {
    return redactSecrets(rawReason);
  }
  if (result?.complete === true) {
    return 'Analysis complete.';
  }
  return 'Optional AI explanation did not complete; verdict uses completed analysis signals.';
}
