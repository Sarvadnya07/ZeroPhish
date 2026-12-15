"use client"

import { motion, AnimatePresence } from "framer-motion"
import type { ScanResult } from "@/lib/sentinel-data"
import { redactDiagnosticObject } from "@/lib/diagnostics"

export function TechLogs({ data, open }: { data: ScanResult; open: boolean }) {
  const payload = redactDiagnosticObject({
    scan_id: data.scanId,
    scan_timestamp: data.scanTimestamp,
    phase: data.phase,
    verdict: data.verdict,
    threat_score: data.threatScore,
    layers_completed: data.layersCompleted,
    tier1: {
      execution: data.tier1.execution,
      authority: data.tier1.authority,
      score: data.tier1.score,
      regex_match: data.tier1.regexCheck.status,
      link_mismatch: data.tier1.linkMismatch.status,
      allowlist: data.tier1.whitelistHit.status,
    },
    tier2: {
      execution: data.tier2.execution,
      score: data.tier2.score,
      domain_intel: data.tier2.domainIntel.status,
      pattern_ml: data.tier2.patternMl.status,
      domain_age: data.tier2.domainAge,
      header_auth: data.tier2.headerAuthNote,
    },
    tier3: {
      execution: data.tier3.execution,
      provider_status: data.tier3.providerStatus,
      provider: data.tier3.providerName,
      model: data.tier3.modelName,
      active: data.tier3.active,
    },
    urls_scanned: data.urls.length,
    evidence_flags: data.evidence.length,
    gateway_diagnostics: data.diagnostics,
  })

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ height: 0, opacity: 0 }}
          animate={{ height: "auto", opacity: 1 }}
          exit={{ height: 0, opacity: 0 }}
          transition={{ duration: 0.25 }}
          className="overflow-hidden"
        >
          <div className="rounded-xl border border-zp-outlineVariant bg-zp-bg p-4 space-y-2">
            <div className="font-mono text-[10px] uppercase tracking-wider text-zp-textSecondary">
              Redacted Technical Diagnostics (secrets &amp; tokens scrubbed)
            </div>
            <pre className="font-mono text-[11px] leading-relaxed text-zp-cyan/85 overflow-x-auto whitespace-pre-wrap">
              {JSON.stringify(payload, null, 2)}
            </pre>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
