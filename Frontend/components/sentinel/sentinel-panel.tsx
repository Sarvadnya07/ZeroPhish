"use client"

import { useState, useEffect } from "react"
import { motion } from "framer-motion"
import { Shield, Radio } from "lucide-react"
import { StatusTicker } from "./status-ticker"
import { ThreatGauge } from "./threat-gauge"
import { AnalysisPipeline } from "./analysis-pipeline"
import { ForensicsPanel } from "./forensics-panel"
import { TacticalActions } from "./tactical-actions"
import { TechLogs } from "./tech-logs"
import { LIVE_IDLE_STATE } from "@/lib/sentinel-data"
import type { ScanResult } from "@/lib/sentinel-data"
import { useAuth } from "@/lib/auth-context"
import { gatewayScanResponseToScanResult, type GatewayScanResponse, type Tier1Report } from "@/lib/live-tier1"

export function SentinelPanel() {
  const { token, loading: authLoading } = useAuth()
  const [scanData, setScanData] = useState<ScanResult>(LIVE_IDLE_STATE)
  const [logsOpen, setLogsOpen] = useState(false)
  const [liveStatus, setLiveStatus] = useState<"online" | "offline" | "connecting">("connecting")

  useEffect(() => {
    if (authLoading) return
    setScanData(LIVE_IDLE_STATE)
    setLogsOpen(false)

    if (!token) {
      setLiveStatus("offline")
      return
    }

    const baseUrl =
      process.env.NEXT_PUBLIC_GATEWAY_URL ||
      process.env.NEXT_PUBLIC_ZEROPHISH_BACKEND_URL ||
      "http://127.0.0.1:8001"
    const authHeaders: Record<string, string> = { Authorization: `Bearer ${token}` }

    let closed = false
    let streamActive = false
    let streamAbort: AbortController | null = null
    let latestPollTimer: ReturnType<typeof setInterval> | null = null
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null
    let lastSeenEventKey = ""

    function eventKey(report: GatewayScanResponse | Tier1Report): string {
      const rep = report as Partial<GatewayScanResponse & Tier1Report>
      const ts = rep?.timestamp || rep?.created_at || "unknown"
      const status = rep?.complete ? "complete" : `L${rep?.layers_completed ?? 0}`
      const score = rep?.final_score ?? rep?.partial_score ?? rep?.tier1?.score ?? ""
      return String(rep?.event_id || `${rep?.scan_id || "unknown"}|${ts}|${status}|${score}`)
    }

    function applyLiveReport(data: GatewayScanResponse | Tier1Report) {
      setScanData(gatewayScanResponseToScanResult(data))
      lastSeenEventKey = eventKey(data)
    }

    async function bootstrapLatest() {
      try {
        const res = await fetch(`${baseUrl}/tier1/latest`, {
          cache: "no-store",
          headers: authHeaders,
          credentials: "include",
        })
        if (!res.ok) return
        const data = (await res.json()) as Tier1Report | null
        if (data && !closed) {
          applyLiveReport(data)
        }
      } catch {
        // ignore network errors during initial bootstrap
      }
    }

    async function pollLatest() {
      if (streamActive) return

      try {
        const res = await fetch(`${baseUrl}/tier1/latest`, {
          cache: "no-store",
          headers: authHeaders,
          credentials: "include",
        })
        if (!res.ok) return
        const data = (await res.json()) as Tier1Report | null
        if (!data || closed) return
        const key = eventKey(data)
        if (key !== lastSeenEventKey) {
          applyLiveReport(data)
          setLiveStatus("online")
        }
      } catch {
        // ignore polling error; stream/reconnect handles live recovery
      }
    }

    async function connectStream(backoffMs = 1200) {
      if (closed) return
      setLiveStatus("connecting")
      streamAbort = new AbortController()

      try {
        const res = await fetch(`${baseUrl}/tier1/stream`, {
          headers: { ...authHeaders, Accept: "text/event-stream" },
          credentials: "include",
          cache: "no-store",
          signal: streamAbort.signal,
        })

        if (!res.ok || !res.body) {
          throw new Error(`SSE HTTP ${res.status}`)
        }

        streamActive = true
        setLiveStatus("online")
        const reader = res.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ""

        while (!closed) {
          const { value, done } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const frames = buffer.split(/\r?\n\r?\n/)
          buffer = frames.pop() ?? ""

          for (const frame of frames) {
            const lines = frame.split(/\r?\n/)
            let eventType = "message"
            const dataLines: string[] = []
            for (const line of lines) {
              if (line.startsWith("event:")) {
                eventType = line.slice(6).trim()
              } else if (line.startsWith("data:")) {
                dataLines.push(line.slice(5).trimStart())
              }
            }
            if (eventType === "ping") {
              setLiveStatus("online")
              continue
            }
            if (dataLines.length > 0) {
              try {
                const parsed = JSON.parse(dataLines.join("\n")) as Tier1Report
                applyLiveReport(parsed)
                setLiveStatus("online")
              } catch {
                // ignore malformed SSE frame
              }
            }
          }
        }
      } catch {
        // fall through to offline/reconnect below
      } finally {
        streamActive = false
        streamAbort = null
      }

      if (!closed) {
        setLiveStatus("offline")
        reconnectTimer = setTimeout(() => {
          if (!closed) void connectStream(Math.min(backoffMs * 2, 10_000))
        }, backoffMs)
      }
    }

    void bootstrapLatest()
    void connectStream()
    latestPollTimer = setInterval(pollLatest, 2500)

    return () => {
      closed = true
      if (latestPollTimer) clearInterval(latestPollTimer)
      if (reconnectTimer) clearTimeout(reconnectTimer)
      streamAbort?.abort()
    }
  }, [authLoading, token])

  return (
    <div className="mx-auto flex min-h-screen w-full max-w-7xl flex-col bg-[#050505] px-4 lg:px-8" suppressHydrationWarning>
      {/* Header */}
      <header className="sticky top-0 z-10 flex items-center justify-between border-b border-[hsl(0,0%,100%)]/[0.06] bg-[#050505]/95 backdrop-blur-md py-4 -mx-4 px-4 lg:-mx-8 lg:px-8">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#00F0FF]/20 bg-[#00F0FF]/10">
            <Shield className="h-5 w-5 text-[#00F0FF]" />
          </div>
          <div>
            <h1 className="text-base font-bold text-[hsl(0,0%,95%)] tracking-tight">
              ZeroPhish
            </h1>
            <p className="font-mono text-xs text-[hsl(0,0%,45%)]">
              Phishing Forensics v3.2
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-[hsl(0,0%,40%)]" />
            <span className="font-mono text-xs text-[hsl(0,0%,40%)] uppercase tracking-widest hidden sm:inline">
              Live Stream
            </span>
            <div className="flex rounded-md border border-[hsl(0,0%,100%)]/[0.06] bg-[hsl(0,0%,5%)] overflow-hidden">
              <div className="px-4 py-2 font-mono text-xs bg-[#00F0FF]/15 text-[#00F0FF]">
                LIVE
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="relative flex h-2.5 w-2.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#00F0FF] opacity-75" />
              <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-[#00F0FF]" />
            </span>
            <span className="font-mono text-xs text-[#00F0FF]">
              {liveStatus.toUpperCase()}
            </span>
          </div>
        </div>
      </header>

      {/* Scrollable body with 2-column grid */}
      <div className="flex-1 overflow-y-auto sentinel-scrollbar py-6">
        <div className="flex flex-col gap-6">
          {/* Status Ticker - Full Width */}
          <StatusTicker phase={scanData.phase} />

          {/* 2-Column Grid Layout */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Left Column */}
            <div className="flex flex-col gap-6">
              {/* Threat Gauge Hero */}
              <motion.div
                layout
                className="rounded-xl border border-[hsl(0,0%,100%)]/[0.06] bg-[hsl(0,0%,7%)]/80 backdrop-blur-md"
              >
                <ThreatGauge
                  score={scanData.threatScore}
                  level={scanData.threatLevel}
                  phase={scanData.phase}
                />
              </motion.div>

              {/* Deep Forensics */}
              <ForensicsPanel data={scanData} />
            </div>

            {/* Right Column */}
            <div className="flex flex-col gap-6">
              {/* Analysis Pipeline */}
              <AnalysisPipeline data={scanData} />
            </div>
          </div>

          {/* Full Width Bottom Section */}
          <div className="flex flex-col gap-6">
            {/* Tech Logs */}
            <TechLogs data={scanData} open={logsOpen} />

            {/* Action Buttons */}
            <TacticalActions
              data={scanData}
              onToggleLogs={() => setLogsOpen((prev) => !prev)}
              logsOpen={logsOpen}
            />
          </div>
        </div>
      </div>
    </div>
  )
}

export default SentinelPanel
