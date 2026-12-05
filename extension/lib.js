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
});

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

export function resolveVerdictState(verdict, score) {
  const raw = String(verdict ?? '').trim().toUpperCase();
  const v = VERDICT_ALIASES[raw] || 'UNKNOWN';
  const numScore = Number.isFinite(Number(score)) ? Number(score) : 0;

  if (v === 'CRITICAL' || numScore >= 70) {
    return { cssClass: 'critical', label: 'CRITICAL', range: '70-100', icon: '✕' };
  }
  if (v === 'SUSPICIOUS' || numScore >= 30) {
    return { cssClass: 'suspicious', label: 'SUSPICIOUS', range: '30-69', icon: '!' };
  }
  if (v === 'OFFLINE' || v === 'ERROR') {
    return { cssClass: 'critical', label: v, range: 'ERROR', icon: '⚠' };
  }
  if (v === 'UNKNOWN') {
    return { cssClass: 'suspicious', label: 'UNKNOWN', range: 'UNRESOLVED', icon: '?' };
  }
  if (v === 'PENDING') {
    return { cssClass: 'pending', label: 'NOT SCANNED', range: 'PENDING', icon: '·' };
  }
  if (v === 'SAFE') {
    return { cssClass: 'safe', label: 'SAFE', range: '0-29', icon: '✓' };
  }
  return { cssClass: 'suspicious', label: 'UNKNOWN', range: 'UNRESOLVED', icon: '?' };
}
