export type ScanPhase = "idle" | "scanning" | "complete"
export type ThreatLevel = "safe" | "warning" | "threat"

export interface TierStatus {
  label: string
  status: "pending" | "running" | "pass" | "fail" | "warning"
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
  threatScore: number
  threatLevel: ThreatLevel
  phase: ScanPhase
  layersCompleted: number

  tier1: {
    regexCheck: TierStatus
    linkMismatch: TierStatus
    whitelistHit: TierStatus
  }

  tier2: {
    spf: TierStatus
    dkim: TierStatus
    dmarc: TierStatus
    domainAge: string
    hostingProvider: string
  }

  tier3: {
    active: boolean
    markers: string[]
    intentProfile: { label: string; value: number }[]
  }

  urls: UrlEntry[]
  evidence: EvidenceItem[]
  flaggedExcerpts: string[]
}

export const LIVE_IDLE_STATE: ScanResult = {
  threatScore: 0,
  threatLevel: "safe",
  phase: "idle",
  layersCompleted: 0,

  tier1: {
    regexCheck: { label: "Regex Pattern Check", status: "pending" },
    linkMismatch: { label: "Link-Text Mismatch", status: "pending" },
    whitelistHit: { label: "Sender Whitelist", status: "pending" },
  },

  tier2: {
    spf: { label: "SPF", status: "pending" },
    dkim: { label: "DKIM", status: "pending" },
    dmarc: { label: "DMARC", status: "pending" },
    domainAge: "Waiting for live data...",
    hostingProvider: "Waiting for live data...",
  },

  tier3: {
    active: false,
    markers: [],
    intentProfile: [],
  },

  urls: [],
  evidence: [],
  flaggedExcerpts: [],
}
