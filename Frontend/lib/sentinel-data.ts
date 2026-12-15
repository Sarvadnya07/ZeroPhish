export type ScanPhase = "idle" | "scanning" | "complete"
export type ThreatLevel = "idle" | "safe" | "warning" | "threat" | "unknown"
export type CanonicalVerdict = "NOT_SCANNED" | "SAFE" | "SUSPICIOUS" | "CRITICAL" | "UNKNOWN"
export type StageExecutionState = "idle" | "running" | "completed" | "degraded" | "failed" | "timeout" | "skipped"
export type ProviderConnectivityState =
  | "idle"
  | "connected"
  | "unavailable"
  | "configuration_error"
  | "timeout"
  | "disabled"

export interface TierStatus {
  label: string
  status: "pending" | "running" | "pass" | "fail" | "warning" | "not_evaluated"
}

export interface UrlEntry {
  displayText: string
  actualUrl: string
  suspicious: boolean
}

export interface EvidenceItem {
  category: string
  label: string
  severity: "low" | "medium" | "high"
}

export interface ScanResult {
  scanId: string | null
  scanTimestamp: string | null
  sender: string | null
  subject: string | null
  threatScore: number | null
  threatLevel: ThreatLevel
  verdict: CanonicalVerdict
  phase: ScanPhase
  layersCompleted: number

  tier1: {
    execution: StageExecutionState
    authority: "server_verified" | "corroborated" | "degraded" | "client_advisory" | "pending"
    score: number | null
    regexCheck: TierStatus
    linkMismatch: TierStatus
    whitelistHit: TierStatus
  }

  tier2: {
    execution: StageExecutionState
    score: number | null
    domainIntel: TierStatus
    patternMl: TierStatus
    headerAuthNote: string
    spf: TierStatus
    dkim: TierStatus
    dmarc: TierStatus
    domainAge: string
    hostingProvider: string
  }

  tier3: {
    active: boolean
    execution: StageExecutionState
    providerStatus: ProviderConnectivityState
    providerName: string | null
    modelName: string | null
    notice: string | null
    reasoning: string | null
    markers: string[]
    intentProfile: { label: string; value: number }[]
  }

  urls: UrlEntry[]
  evidence: EvidenceItem[]
  flaggedExcerpts: string[]
  diagnostics: Record<string, unknown> | null
}

export const LIVE_IDLE_STATE: ScanResult = {
  scanId: null,
  scanTimestamp: null,
  sender: null,
  subject: null,
  threatScore: null,
  threatLevel: "idle",
  verdict: "NOT_SCANNED",
  phase: "idle",
  layersCompleted: 0,

  tier1: {
    execution: "idle",
    authority: "pending",
    score: null,
    regexCheck: { label: "Regex Pattern Check", status: "pending" },
    linkMismatch: { label: "Link-Text Mismatch", status: "pending" },
    whitelistHit: { label: "Sender Allowlist", status: "pending" },
  },

  tier2: {
    execution: "idle",
    score: null,
    domainIntel: { label: "Domain Intelligence", status: "pending" },
    patternMl: { label: "Lexical & ML Pattern Analysis", status: "pending" },
    headerAuthNote: "SPF / DKIM / DMARC evaluated in raw EML Scanner",
    spf: { label: "SPF", status: "not_evaluated" },
    dkim: { label: "DKIM", status: "not_evaluated" },
    dmarc: { label: "DMARC", status: "not_evaluated" },
    domainAge: "Awaiting scan",
    hostingProvider: "Not evaluated in live feed",
  },

  tier3: {
    active: false,
    execution: "idle",
    providerStatus: "idle",
    providerName: null,
    modelName: null,
    notice: null,
    reasoning: null,
    markers: [],
    intentProfile: [],
  },

  urls: [],
  evidence: [],
  flaggedExcerpts: [],
  diagnostics: null,
}
