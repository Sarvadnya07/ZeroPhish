export const BRAND_TOKENS = {
  name: "ZeroPhish",
  subtitle: "Email Security Workspace",
  cyan: "#22D3EE",
  blue: "#3B82F6",
} as const;

export const SURFACE_TOKENS = {
  dark: {
    bg: "#0B1120",
    surface: "#111827",
    container: "#172235",
    elevated: "#1E293B",
    textPrimary: "#F8FAFC",
    textSecondary: "#94A3B8",
    outline: "#334155",
    outlineVariant: "#263449",
  },
  light: {
    bg: "#F8FAFC",
    surface: "#FFFFFF",
    low: "#F1F5F9",
    container: "#E2E8F0",
    elevated: "#CBD5E1",
    textPrimary: "#0F172A",
    textSecondary: "#475569",
    outline: "#CBD5E1",
    outlineVariant: "#E2E8F0",
  },
} as const;

export const VERDICT_TOKENS = {
  SAFE: {
    hex: "#34D399",
    onHex: "#052E16",
    lightText: "#047857",
    lightSurface: "#ECFDF5",
    label: "SAFE",
    description: "Low risk based on completed signals",
  },
  SUSPICIOUS: {
    hex: "#FBBF24",
    onHex: "#451A03",
    lightText: "#B45309",
    lightSurface: "#FFFBEB",
    label: "SUSPICIOUS",
    description: "Anomalous signals detected — verify carefully",
  },
  CRITICAL: {
    hex: "#F87171",
    onHex: "#450A0A",
    lightText: "#B91C1C",
    lightSurface: "#FEF2F2",
    label: "CRITICAL",
    description: "High-confidence phishing indicators detected",
  },
  UNKNOWN: {
    hex: "#94A3B8",
    onHex: "#0F172A",
    lightText: "#475569",
    lightSurface: "#F1F5F9",
    label: "UNKNOWN",
    description: "Assessment could not be reliably resolved",
  },
  NOT_SCANNED: {
    hex: "#94A3B8",
    onHex: "#0F172A",
    lightText: "#475569",
    lightSurface: "#F1F5F9",
    label: "NOT SCANNED",
    description: "Ready — awaiting email or page scan",
  },
} as const;

export type VerdictTokenKey = keyof typeof VERDICT_TOKENS;

/**
 * Normalize raw API or UI verdict strings deterministically.
 * Missing or unrecognized values map to UNKNOWN, never SAFE.
 * NOT_SCANNED is only returned for explicit idle / pending states.
 */
export function normalizeVerdictKey(
  verdict?: string | null,
  options: { allowNotScanned?: boolean } = {},
): VerdictTokenKey {
  const raw = String(verdict ?? "").trim().toUpperCase();
  if (raw === "NOT_SCANNED" || raw === "NOT SCANNED" || raw === "PENDING" || raw === "IDLE") {
    return options.allowNotScanned ? "NOT_SCANNED" : "UNKNOWN";
  }
  if (raw === "SAFE") return "SAFE";
  if (raw === "SUSPICIOUS" || raw === "SPAM") return "SUSPICIOUS";
  if (raw === "CRITICAL" || raw === "PHISHING") return "CRITICAL";
  return "UNKNOWN";
}
