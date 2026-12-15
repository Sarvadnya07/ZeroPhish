import type {
  CanonicalVerdict,
  EvidenceItem,
  ProviderConnectivityState,
  ScanResult,
  StageExecutionState,
  ThreatLevel,
  TierStatus,
  UrlEntry,
} from "./sentinel-data"
import { redactDiagnosticObject, redactSecrets } from "./diagnostics"

export type Tier1Category = "safe" | "spam" | "phishing"

export interface Tier1HeuristicItem {
  check: string
  points?: number
  detail?: string
  kind?: string
}

/**
 * Modern canonical API Gateway scan response interface.
 * Authoritative schema emitted by Backend/gateway.py and received via SSE / polling.
 */
export interface GatewayScanResponse {
  scan_id: string
  timestamp?: string
  sender?: string
  subject?: string
  final_score?: number | null
  partial_score?: number | null
  verdict?: "SAFE" | "SUSPICIOUS" | "CRITICAL" | "UNKNOWN" | string
  layers_completed?: number
  complete?: boolean
  tier3_status?: string
  evidence?: string[]
  combined_evidence?: string[]
  requires_visual_check?: boolean
  threat_analysis?: {
    category?: string
    reasoning?: string
    requires_visual_check?: boolean
  }
  tier_details?: {
    tier1?: { score: number; status?: string }
    tier2?: { score: number; status?: string }
    tier3?: { score: number | null; status?: string }
    vision?: { score: number | null; status?: string }
  }
  tier1?: {
    score: number
    status?: string
    source?: string
    client_advisory?: boolean
    evidence?: string[]
  }
  tier2?: {
    score: number
    status?: string
    domain_analysis?: { status?: string; score?: number }
    threat_analysis?: { status?: string; score?: number }
    threat_details?: { category?: string; reasoning?: string; threat_level?: number }
    evidence?: string[]
  }
  tier3?: {
    score: number | null
    status?: string
    category?: string
    reasoning?: string
    flagged_phrases?: string[]
    provider?: string
    model?: string
    requires_visual_check?: boolean
  }
  vision?: { visual_score?: number | null; status?: string; visual_category?: string; requires_followup?: boolean }
  links?: { href: string; text?: string | null }[]
}

/**
 * @deprecated Legacy Tier 1 report schema. Retained for backwards compatibility.
 */
export interface Tier1Report {
  version: number
  event_id?: string | null
  scan_id: string
  created_at: string
  source: string
  email: {
    subject?: string | null
    senderEmail?: string | null
    senderName?: string | null
  }
  links: { href: string; text?: string | null }[]
  tier1: {
    score: number
    category: Tier1Category
    summary: string
    evidence: Tier1HeuristicItem[]
    reasons: string[]
    heuristics_score?: number | null
    ml_enabled?: boolean
    ml_threat_level?: number | null
    ml_category?: Tier1Category | null
    ml_confidence?: number | null
    ml_label?: string | null
    ml_model?: string | null
    ml_reasoning?: string | null
  }
  layers_completed?: number
}

const AI_NON_THREAT_CATEGORIES = new Set([
  "PROCESSING",
  "AI_UNAVAILABLE",
  "AI_PROVIDER_ERROR",
  "AI_TIMEOUT",
  "AI_RATE_LIMITED",
  "AI_INVALID_RESPONSE",
])

function threatLevelFromCategory(category: Tier1Category): ThreatLevel {
  if (category === "phishing") return "threat"
  if (category === "spam") return "warning"
  return "safe"
}

function verdictFromCategory(category: Tier1Category): CanonicalVerdict {
  if (category === "phishing") return "CRITICAL"
  if (category === "spam") return "SUSPICIOUS"
  return "SAFE"
}

function categoryFromScore(score: number): Tier1Category {
  if (score >= 70) return "phishing"
  if (score >= 30) return "spam"
  return "safe"
}

function tierStatus(label: string, status: TierStatus["status"]): TierStatus {
  return { label, status }
}

export function evidenceToItems(evidence: Tier1HeuristicItem[]): EvidenceItem[] {
  const items: EvidenceItem[] = []

  for (const e of evidence || []) {
    const check = e?.check || "signal"
    const detail = e?.detail || ""
    const kind = e?.kind || ""

    const severity: EvidenceItem["severity"] =
      check === "brand_mismatch" || check === "sender_spoof" || kind === "credential"
        ? "high"
        : check === "homograph" || check === "punycode" || check === "ip_url"
          ? "high"
          : check === "shortener" || check === "tld" || kind === "financial" || kind === "urgency"
            ? "medium"
            : "low"

    const category =
      kind === "credential"
        ? "Credential"
        : kind === "financial"
          ? "Financial"
          : kind === "urgency"
            ? "Urgency"
            : check === "sender_allowlist"
              ? "Sender"
              : check === "brand_mismatch"
                ? "Link"
                : check === "sender_spoof"
                  ? "Impersonation"
                  : "Signal"

    items.push({
      category,
      label: detail || check,
      severity,
    })
  }

  return items.slice(0, 12)
}

function urlsFromLinks(links: { href: string; text?: string | null }[], suspicious: boolean): UrlEntry[] {
  return (links || [])
    .filter((l) => typeof l?.href === "string" && l.href.length > 0)
    .slice(0, 12)
    .map((l) => ({
      displayText: (l.text && l.text.trim().length > 0 ? l.text.trim() : l.href).slice(0, 64),
      actualUrl: l.href,
      suspicious,
    }))
}

function resolveTier3State(
  gw: Partial<GatewayScanResponse>,
  t1: Partial<Tier1Report>,
  phase: ScanResult["phase"],
  layersCompleted: number,
  displayScore: number | null,
): ScanResult["tier3"] {
  const rawStatus = String(
    gw.tier3_status ?? gw.tier_details?.tier3?.status ?? gw.tier3?.status ?? "",
  )
    .trim()
    .toLowerCase()
  const rawCategory = String(gw.tier3?.category ?? gw.threat_analysis?.category ?? "").trim()
  const upperCategory = rawCategory.toUpperCase()
  const rawReasoning =
    gw.tier3?.reasoning ?? gw.threat_analysis?.reasoning ?? t1.tier1?.ml_reasoning ?? ""
  const providerName = gw.tier3?.provider ?? null
  const modelName = gw.tier3?.model ?? null
  const flaggedPhrases = Array.isArray(gw.tier3?.flagged_phrases)
    ? gw.tier3.flagged_phrases.filter(Boolean).map((p) => redactSecrets(String(p)))
    : []

  const hasLegacyMl = Boolean(t1.tier1?.ml_reasoning)
  const isRunningPlaceholder =
    phase === "scanning" &&
    !hasLegacyMl &&
    (!rawStatus || rawStatus === "processing") &&
    (!upperCategory || upperCategory === "PROCESSING")

  if (isRunningPlaceholder) {
    return {
      active: false,
      execution: "running",
      providerStatus: "idle",
      providerName,
      modelName,
      notice: null,
      reasoning: null,
      markers: [],
      intentProfile: [],
    }
  }

  const isFailureOrUnavailable =
    rawStatus === "failed" ||
    rawStatus === "timeout" ||
    rawStatus === "unavailable" ||
    rawStatus === "skipped" ||
    AI_NON_THREAT_CATEGORIES.has(upperCategory)

  if (isFailureOrUnavailable) {
    let execution: StageExecutionState = "failed"
    let providerStatus: ProviderConnectivityState = "unavailable"
    let notice = "AI explanation unavailable. The risk verdict is based on the completed analysis signals."

    if (
      providerName === "disabled" ||
      /disabled in user privacy/i.test(rawReasoning)
    ) {
      execution = "skipped"
      providerStatus = "disabled"
      notice =
        "Optional AI explanation skipped (external AI is disabled in your privacy settings). The risk verdict is based on the completed analysis signals."
    } else if (
      rawStatus === "unavailable" ||
      /not configured|no tier 3 ai provider|no active byok/i.test(rawReasoning)
    ) {
      execution = "skipped"
      providerStatus = "configuration_error"
      notice =
        "AI explanation unavailable (no AI provider configured). The risk verdict is based on the completed analysis signals."
    } else if (rawStatus === "timeout" || upperCategory === "AI_TIMEOUT") {
      execution = "timeout"
      providerStatus = "timeout"
      notice =
        "AI explanation timed out. The risk verdict is based on the completed analysis signals."
    } else if (rawStatus === "skipped") {
      execution = "skipped"
      providerStatus = "unavailable"
      notice =
        "Optional AI explanation was skipped. The risk verdict is based on the completed analysis signals."
    }

    return {
      active: false,
      execution,
      providerStatus,
      providerName,
      modelName,
      notice,
      reasoning: null,
      markers: [],
      intentProfile: [],
    }
  }

  const t3Score =
    gw.tier_details?.tier3?.score ??
    (gw.tier3?.score !== undefined && gw.tier3.score !== null ? gw.tier3.score : null)

  const hasCompletedTier3 =
    rawStatus === "complete" ||
    rawStatus === "success" ||
    hasLegacyMl ||
    (phase === "complete" && (layersCompleted >= 3 || (t3Score !== null && t3Score > 0)))

  if (!hasCompletedTier3) {
    return {
      active: false,
      execution: phase === "complete" ? "skipped" : "idle",
      providerStatus: "idle",
      providerName,
      modelName,
      notice:
        phase === "complete"
          ? "Optional AI explanation was not produced for this scan. The risk verdict is based on the completed analysis signals."
          : null,
      reasoning: null,
      markers: [],
      intentProfile: [],
    }
  }

  const sanitizedReasoning = rawReasoning ? redactSecrets(rawReasoning) : null
  const markers =
    flaggedPhrases.length > 0
      ? flaggedPhrases
      : sanitizedReasoning
        ? [sanitizedReasoning]
        : []

  const intentScore =
    displayScore !== null
      ? Math.max(0, Math.min(100, Math.round(displayScore)))
      : t3Score !== null && Number.isFinite(Number(t3Score))
        ? Math.max(0, Math.min(100, Math.round(Number(t3Score))))
        : 0

  return {
    active: true,
    execution: "completed",
    providerStatus: "connected",
    providerName,
    modelName,
    notice: null,
    reasoning: sanitizedReasoning,
    markers,
    intentProfile:
      rawCategory && !AI_NON_THREAT_CATEGORIES.has(upperCategory)
        ? [{ label: rawCategory, value: intentScore }]
        : [],
  }
}

/**
 * Canonical adapter: converts modern GatewayScanResponse (or legacy Tier1Report)
 * into the frontend ScanResult view model.
 *
 * GatewayScanResponse is authoritative.
 */
export function gatewayScanResponseToScanResult(report: GatewayScanResponse | Tier1Report): ScanResult {
  const gw = (report ?? {}) as Partial<GatewayScanResponse>
  const t1 = (report ?? {}) as Partial<Tier1Report>

  const hasNumericScore =
    (gw.final_score !== undefined && gw.final_score !== null && Number.isFinite(Number(gw.final_score))) ||
    (gw.partial_score !== undefined && gw.partial_score !== null && Number.isFinite(Number(gw.partial_score))) ||
    (t1.tier1?.score !== undefined && t1.tier1?.score !== null && Number.isFinite(Number(t1.tier1.score)))

  const rawScore =
    gw.final_score !== undefined && gw.final_score !== null
      ? Number(gw.final_score)
      : gw.partial_score !== undefined && gw.partial_score !== null
        ? Number(gw.partial_score)
        : typeof t1.tier1?.score === "number"
          ? t1.tier1.score
          : null

  const score =
    rawScore !== null && Number.isFinite(rawScore)
      ? Math.max(0, Math.min(100, Math.round(rawScore)))
      : null

  // 2. Resolve canonical verdict & threatLevel (never coerce UNKNOWN or malformed payloads to SAFE/SUSPICIOUS)
  let verdict: CanonicalVerdict
  let threatLevel: ThreatLevel
  const normalizedGwVerdict = typeof gw.verdict === "string" ? gw.verdict.trim().toUpperCase() : ""

  if (normalizedGwVerdict === "CRITICAL") {
    verdict = "CRITICAL"
    threatLevel = "threat"
  } else if (normalizedGwVerdict === "SUSPICIOUS") {
    verdict = "SUSPICIOUS"
    threatLevel = "warning"
  } else if (normalizedGwVerdict === "SAFE") {
    verdict = "SAFE"
    threatLevel = "safe"
  } else if (normalizedGwVerdict === "UNKNOWN") {
    verdict = "UNKNOWN"
    threatLevel = "unknown"
  } else if (normalizedGwVerdict.length > 0) {
    verdict = "UNKNOWN"
    threatLevel = "unknown"
  } else if (hasNumericScore && score !== null) {
    const derivedCat = categoryFromScore(score)
    verdict = verdictFromCategory(derivedCat)
    threatLevel = threatLevelFromCategory(derivedCat)
  } else {
    verdict = "UNKNOWN"
    threatLevel = "unknown"
  }

  // 3. Process layers and phase
  const layersCompleted = gw.layers_completed ?? (gw.complete ? 3 : t1.layers_completed ?? (hasNumericScore ? 1 : 0))
  const phase: ScanResult["phase"] =
    gw.complete === true
      ? "complete"
      : gw.complete === false
        ? "scanning"
        : layersCompleted > 0 && layersCompleted < 3
          ? "scanning"
          : layersCompleted >= 3
            ? "complete"
            : "complete"

  // 4. Tier scores & statuses
  const t1ScoreRaw =
    gw.tier_details?.tier1?.score ?? (gw.tier1?.score !== undefined ? gw.tier1.score : t1.tier1?.score ?? null)
  const t1Score = t1ScoreRaw !== null && Number.isFinite(Number(t1ScoreRaw)) ? Number(t1ScoreRaw) : null

  const t2ScoreRaw =
    gw.tier_details?.tier2?.score ?? (gw.tier2?.score !== undefined ? gw.tier2.score : null)
  const t2Score = t2ScoreRaw !== null && Number.isFinite(Number(t2ScoreRaw)) ? Number(t2ScoreRaw) : null

  // 5. Evidence mapping
  let evidenceItems: EvidenceItem[] = []
  const evList =
    Array.isArray(gw.combined_evidence) && gw.combined_evidence.length > 0
      ? gw.combined_evidence
      : Array.isArray(gw.evidence) && gw.evidence.length > 0
        ? gw.evidence
        : []

  if (evList.length > 0) {
    evidenceItems = evList.slice(0, 12).map((item: string) => {
      const text = redactSecrets(String(item))
      const lower = text.toLowerCase()
      const isHigh =
        lower.includes("phish") ||
        lower.includes("spoof") ||
        lower.includes("punycode") ||
        lower.includes("critical")
      const isMed =
        lower.includes("suspicious") ||
        lower.includes("shortener") ||
        lower.includes("urgency") ||
        lower.includes("financial")
      const category = lower.startsWith("ai:")
        ? "AI Semantic"
        : lower.includes("domain")
          ? "Domain Intel"
          : lower.includes("link")
            ? "Link Analysis"
            : lower.includes("sender")
              ? "Impersonation"
              : "Threat Signal"
      return {
        category,
        label: text,
        severity: isHigh ? "high" : isMed ? "medium" : "low",
      }
    })
  } else if (Array.isArray(t1.tier1?.evidence)) {
    evidenceItems = evidenceToItems(t1.tier1?.evidence ?? [])
  }

  // Heuristic status indicators
  const legacyEvidence = t1.tier1?.evidence ?? []
  const checks = new Set(legacyEvidence.map((e) => e?.check).filter(Boolean))
  const kinds = new Set(legacyEvidence.map((e) => e?.kind).filter(Boolean))
  const numericT1 = t1Score ?? 0
  const hasTier1Signal = legacyEvidence.length > 0 || evList.length > 0 || numericT1 > 0 || t1Score !== null

  const regexStatus: TierStatus["status"] = !hasTier1Signal
    ? "pending"
    : kinds.has("credential") || numericT1 >= 70
      ? "fail"
      : kinds.has("urgency") || kinds.has("financial") || numericT1 >= 30
        ? "warning"
        : "pass"

  const linkStatus: TierStatus["status"] = !hasTier1Signal
    ? "pending"
    : checks.has("brand_mismatch") ||
        checks.has("homograph") ||
        checks.has("punycode") ||
        checks.has("ip_url") ||
        numericT1 >= 70
      ? "fail"
      : checks.has("shortener") || checks.has("tld")
        ? "warning"
        : "pass"

  const whitelistStatus: TierStatus["status"] =
    checks.has("sender_spoof") || checks.has("sender_homograph") || checks.has("sender_punycode")
      ? "fail"
      : checks.has("sender_allowlist")
        ? "pass"
        : checks.has("sender")
          ? "warning"
          : "pending"

  const tier1Authority =
    gw.tier1?.source === "corroborated" || gw.tier1?.client_advisory
      ? "corroborated"
      : gw.tier1?.source === "degraded"
        ? "degraded"
        : t1.tier1 && !gw.tier_details?.tier1 && !gw.tier1
          ? "client_advisory"
          : t1Score !== null
            ? "server_verified"
            : "pending"

  const tier1Execution: StageExecutionState =
    tier1Authority === "degraded"
      ? "degraded"
      : t1Score !== null || hasTier1Signal
        ? "completed"
        : "idle"

  const t2RawStatus = String(
    gw.tier_details?.tier2?.status ?? gw.tier2?.status ?? gw.tier2?.threat_analysis?.status ?? "",
  ).toUpperCase()
  const t2DomainStatus = String(gw.tier2?.domain_analysis?.status ?? "").toUpperCase()
  const hasTier2 = Boolean(gw.tier_details?.tier2 || gw.tier2 || t2Score !== null)
  const tier2Execution: StageExecutionState = !hasTier2
    ? phase === "scanning"
      ? "running"
      : "idle"
    : t2RawStatus === "ERROR" || t2DomainStatus === "ERROR" || t2DomainStatus === "LOOKUP_FAILED"
      ? "degraded"
      : "completed"

  const domainIntelStatus: TierStatus["status"] = !hasTier2
    ? "not_evaluated"
    : t2DomainStatus === "CRITICAL" || (t2Score !== null && t2Score >= 70)
      ? "fail"
      : t2DomainStatus === "SUSPICIOUS" || t2DomainStatus === "LOOKUP_FAILED" || t2DomainStatus === "UNKNOWN" || (t2Score !== null && t2Score >= 30)
        ? "warning"
        : "pass"

  const patternMlStatus: TierStatus["status"] = !hasTier2
    ? "not_evaluated"
    : t2RawStatus === "CRITICAL" || (t2Score !== null && t2Score >= 70)
      ? "fail"
      : t2RawStatus === "SUSPICIOUS" || t2RawStatus === "ERROR" || (t2Score !== null && t2Score >= 30)
        ? "warning"
        : "pass"

  const tier3State = resolveTier3State(gw, t1, phase, layersCompleted, score)

  const linkSuspicious =
    verdict === "CRITICAL" ||
    verdict === "SUSPICIOUS" ||
    (score !== null && categoryFromScore(score) !== "safe")

  const diagnostics = redactDiagnosticObject({
    scan_id: gw.scan_id ?? t1.scan_id ?? null,
    timestamp: gw.timestamp ?? t1.created_at ?? null,
    verdict,
    threat_score: score,
    phase,
    layers_completed: layersCompleted,
    tier1_authority: tier1Authority,
    tier1_score: t1Score,
    tier2_execution: tier2Execution,
    tier2_score: t2Score,
    tier3_execution: tier3State.execution,
    tier3_provider_status: tier3State.providerStatus,
    tier3_provider: tier3State.providerName,
    tier3_model: tier3State.modelName,
    tier3_category: gw.tier3?.category ?? gw.threat_analysis?.category ?? null,
    tier3_diagnostic_reason: gw.tier3?.reasoning ?? gw.threat_analysis?.reasoning ?? null,
  })

  return {
    scanId: gw.scan_id ?? t1.scan_id ?? null,
    scanTimestamp: gw.timestamp ?? t1.created_at ?? null,
    sender: gw.sender ?? t1.email?.senderEmail ?? null,
    subject: gw.subject ?? t1.email?.subject ?? null,
    threatScore: score,
    threatLevel,
    verdict,
    phase,
    layersCompleted,

    tier1: {
      execution: tier1Execution,
      authority: tier1Authority,
      score: t1Score,
      regexCheck: tierStatus("Regex Pattern Check", regexStatus),
      linkMismatch: tierStatus("Link-Text Mismatch", linkStatus),
      whitelistHit: tierStatus("Sender Allowlist", whitelistStatus),
    },

    tier2: {
      execution: tier2Execution,
      score: t2Score,
      domainIntel: tierStatus("Domain Intelligence", domainIntelStatus),
      patternMl: tierStatus("Lexical & ML Pattern Analysis", patternMlStatus),
      headerAuthNote: "SPF / DKIM / DMARC evaluated in raw EML Scanner",
      spf: tierStatus("SPF", "not_evaluated"),
      dkim: tierStatus("DKIM", "not_evaluated"),
      dmarc: tierStatus("DMARC", "not_evaluated"),
      domainAge: hasTier2 ? ((t2Score ?? 0) >= 70 ? "Suspicious / New" : "Established") : "Not available",
      hostingProvider: "Not evaluated in live feed",
    },

    tier3: tier3State,

    urls: urlsFromLinks(gw.links ?? t1.links ?? [], linkSuspicious),
    evidence: evidenceItems,
    flaggedExcerpts:
      evList.length > 0
        ? evList.map((e: string) => `**Evidence**: ${redactSecrets(String(e))}`)
        : t1.tier1?.reasons?.map((r) => `**Reason**: ${redactSecrets(String(r))}`) ?? [],
    diagnostics,
  }
}

/**
 * @deprecated Legacy adapter function. Use `gatewayScanResponseToScanResult` instead.
 * Retained for backwards compatibility with older components and tests.
 */
export function tier1ReportToScanResult(report: Tier1Report): ScanResult {
  return gatewayScanResponseToScanResult(report)
}
