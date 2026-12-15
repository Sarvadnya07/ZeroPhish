"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { CheckCircle2, FileCode2, Flag, Loader2, AlertCircle } from "lucide-react"
import type { ScanResult } from "@/lib/sentinel-data"
import { useAuth } from "@/lib/auth-context"
import { api } from "@/lib/api"
import { redactSecrets } from "@/lib/diagnostics"

export function TacticalActions({
  data,
  onToggleLogs,
  logsOpen,
}: {
  data: ScanResult
  onToggleLogs: () => void
  logsOpen: boolean
}) {
  const { token, role } = useAuth()
  const [confirming, setConfirming] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [reportedId, setReportedId] = useState<string | null>(null)
  const [reportError, setReportError] = useState<string | null>(null)

  useEffect(() => {
    setConfirming(false)
    setSubmitting(false)
    setReportedId(null)
    setReportError(null)
  }, [data.scanId, data.scanTimestamp])

  const isComplete = data.phase === "complete" && data.scanId !== null
  if (!isComplete) {
    return null
  }

  const canReport = Boolean(token) && role !== "readonly"

  async function handleReportIncident() {
    if (!token || !canReport || submitting) return
    if (!confirming) {
      setConfirming(true)
      setReportError(null)
      return
    }

    setSubmitting(true)
    setReportError(null)
    try {
      const severity =
        data.threatLevel === "threat"
          ? "critical"
          : data.threatLevel === "warning"
            ? "medium"
            : "low"
      const evidenceLines = data.evidence.slice(0, 6).map((e) => e.label)
      const incident = await api.incidents.create(
        {
          title: `Scan report: ${data.subject || data.sender || data.scanId}`,
          description: `Verdict: ${data.verdict}${data.threatScore !== null ? ` (${data.threatScore}/100)` : ""}. ${
            evidenceLines.length > 0 ? `Signals: ${evidenceLines.join("; ")}` : "Submitted from Live Sentinel."
          }`,
          severity,
          scan_id: data.scanId ?? undefined,
          sender: data.sender ?? undefined,
          subject: data.subject ?? undefined,
          final_score: data.threatScore ?? undefined,
          evidence: evidenceLines,
        },
        token,
      )
      setReportedId(incident?.id || "created")
      setConfirming(false)
    } catch (err) {
      setReportError(redactSecrets(err instanceof Error ? err.message : "Unable to submit incident report"))
      setConfirming(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-3 pt-2">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {reportedId ? (
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[#34D399]/30 bg-[#34D399]/10 px-4 py-2.5 text-xs font-medium text-[#34D399]">
            <span className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              Incident Reported ({reportedId})
            </span>
            <Link href="/dashboard/incidents" className="underline hover:text-zp-textPrimary">
              View Incidents
            </Link>
          </div>
        ) : confirming ? (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={submitting || !canReport}
              onClick={handleReportIncident}
              className="flex-1 flex items-center justify-center gap-2 rounded-lg border border-[#F87171]/40 bg-[#F87171]/15 py-2.5 px-3 font-semibold text-xs text-[#F87171] hover:bg-[#F87171]/25 disabled:opacity-50 transition-colors"
            >
              {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Flag className="h-3.5 w-3.5" />}
              {submitting ? "Submitting Incident..." : "Confirm Incident Report"}
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => setConfirming(false)}
              className="rounded-lg border border-zp-outlineVariant bg-zp-container px-3 py-2.5 text-xs text-zp-textSecondary hover:text-zp-textPrimary"
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            type="button"
            disabled={!canReport}
            title={!canReport ? "Sign in with write access to report incidents" : undefined}
            onClick={handleReportIncident}
            className="flex items-center justify-center gap-2 rounded-lg border border-zp-cyan/30 bg-zp-cyan/10 py-2.5 px-4 font-semibold text-xs text-zp-cyan hover:bg-zp-cyan/20 disabled:opacity-50 transition-colors"
          >
            <Flag className="h-3.5 w-3.5" />
            Report Incident
          </button>
        )}

        <button
          type="button"
          onClick={onToggleLogs}
          className="flex items-center justify-center gap-2 rounded-lg border border-zp-outlineVariant bg-zp-container py-2.5 px-4 text-xs font-mono text-zp-textSecondary hover:text-zp-textPrimary hover:border-zp-outline transition-colors"
        >
          <FileCode2 className="h-3.5 w-3.5" />
          {logsOpen ? "Hide Technical Diagnostics" : "Technical Diagnostics"}
        </button>
      </div>

      {reportError && (
        <div role="alert" className="flex items-center gap-2 rounded-lg border border-[#F87171]/30 bg-[#F87171]/10 px-3 py-2 text-xs text-[#F87171]">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          <span>Failed to report incident: {reportError}</span>
        </div>
      )}
    </div>
  )
}
