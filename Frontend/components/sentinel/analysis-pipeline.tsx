"use client"

import React from "react"
import { motion } from "framer-motion"
import {
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  Loader2,
  Clock,
  Fingerprint,
  Server,
  Brain,
  Sparkles,
  MinusCircle,
  GitBranch,
} from "lucide-react"
import type { ScanResult, StageExecutionState, TierStatus } from "@/lib/sentinel-data"
import { ProviderStatusNotice, VerdictBadge } from "@/components/shared/status-primitives"

function StatusIcon({ status }: { status: TierStatus["status"] }) {
  switch (status) {
    case "pass":
      return <ShieldCheck className="h-3.5 w-3.5 text-[#34D399]" />
    case "fail":
      return <ShieldX className="h-3.5 w-3.5 text-[#F87171]" />
    case "warning":
      return <AlertTriangle className="h-3.5 w-3.5 text-[#FBBF24]" />
    case "running":
      return <Loader2 className="h-3.5 w-3.5 text-[#22D3EE] animate-spin" />
    case "not_evaluated":
      return <MinusCircle className="h-3.5 w-3.5 text-[#94A3B8]" />
    case "pending":
    default:
      return <Clock className="h-3.5 w-3.5 text-[#94A3B8]" />
  }
}

function statusColor(status: TierStatus["status"]) {
  switch (status) {
    case "pass":
      return "text-[#34D399]"
    case "fail":
      return "text-[#F87171]"
    case "warning":
      return "text-[#FBBF24]"
    case "running":
      return "text-[#22D3EE]"
    case "not_evaluated":
    case "pending":
    default:
      return "text-zp-textSecondary"
  }
}

function statusText(status: TierStatus["status"]) {
  return status === "not_evaluated" ? "not evaluated" : status
}

function ExecutionBadge({ state, label }: { state: StageExecutionState; label?: string }) {
  const palette =
    state === "completed"
      ? "border-[#34D399]/30 bg-[#34D399]/10 text-[#34D399]"
      : state === "running"
        ? "border-[#22D3EE]/30 bg-[#22D3EE]/10 text-[#22D3EE]"
        : state === "degraded" || state === "timeout"
          ? "border-[#FBBF24]/30 bg-[#FBBF24]/10 text-[#FBBF24]"
          : state === "failed"
            ? "border-[#F87171]/30 bg-[#F87171]/10 text-[#F87171]"
            : "border-zp-outline bg-zp-container text-zp-textSecondary"

  return (
    <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wide ${palette}`}>
      {label ?? state}
    </span>
  )
}

function TierCheck({ item }: { item: TierStatus }) {
  return (
    <div className="flex items-center justify-between py-1">
      <span className="font-mono text-xs text-zp-textPrimary/85">{item.label}</span>
      <div className="flex items-center gap-1.5">
        <StatusIcon status={item.status} />
        <span className={`font-mono text-xs uppercase ${statusColor(item.status)}`}>
          {statusText(item.status)}
        </span>
      </div>
    </div>
  )
}

function TierCard({
  eyebrow,
  title,
  icon: Icon,
  badge,
  children,
  delay,
  glowing,
  hasConnector = true,
}: {
  eyebrow: string
  title: string
  icon: React.ElementType
  badge?: React.ReactNode
  children: React.ReactNode
  delay: number
  glowing?: boolean
  hasConnector?: boolean
}) {
  return (
    <motion.div
      initial={{ opacity: 0, x: -12 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ delay, duration: 0.35 }}
      className="relative"
    >
      {hasConnector && (
        <div className="absolute left-5 top-full h-4 w-px bg-zp-outline" />
      )}

      <div className="rounded-xl border border-zp-outlineVariant bg-zp-surface p-4">
        <div className="flex items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border ${
                glowing
                  ? "border-zp-cyan/40 bg-zp-cyan/10"
                  : "border-zp-outlineVariant bg-zp-container"
              }`}
            >
              <Icon
                className={`h-5 w-5 ${glowing ? "text-zp-cyan" : "text-zp-textSecondary"}`}
              />
            </div>
            <div className="min-w-0">
              <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-zp-textSecondary">
                {eyebrow}
              </span>
              <h3 className="text-sm font-semibold text-zp-textPrimary truncate">{title}</h3>
            </div>
          </div>
          {badge}
        </div>
        {children}
      </div>
    </motion.div>
  )
}

export function AnalysisPipeline({ data }: { data: ScanResult }) {
  const authorityLabel =
    data.tier1.authority === "corroborated"
      ? "server + client advisory"
      : data.tier1.authority === "server_verified"
        ? "server authoritative"
        : data.tier1.authority === "client_advisory"
          ? "client advisory"
          : data.tier1.authority === "degraded"
            ? "degraded"
            : "standby"

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between px-1">
        <h2 className="font-mono text-[11px] font-bold uppercase tracking-widest text-zp-textSecondary">
          Layered Detection Pipeline
        </h2>
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1">
            {[1, 2, 3].map((i) => (
              <div
                key={i}
                className={`h-1.5 w-4 rounded-full transition-all duration-300 ${
                  i <= data.layersCompleted ? "bg-zp-cyan" : "bg-zp-elevated"
                }`}
              />
            ))}
          </div>
          <span className="font-mono text-[11px] text-zp-cyan">
            L{data.layersCompleted}/3
          </span>
        </div>
      </div>

      {/* Ingress flow summary matching actual gateway authority */}
      <div className="rounded-lg border border-zp-outlineVariant bg-zp-container/70 px-3 py-2 font-mono text-[11px] text-zp-textSecondary">
        Gmail / Page Context → Chrome Extension (advisory pre-check) → FastAPI Gateway
      </div>

      {/* Tier 1: Authoritative Server Heuristics */}
      <TierCard
        eyebrow="Tier 1 · Server Authoritative"
        title="Deterministic Heuristics"
        icon={Fingerprint}
        delay={0.05}
        badge={
          <div className="flex items-center gap-1.5 shrink-0">
            <ExecutionBadge state={data.tier1.execution} label={authorityLabel} />
          </div>
        }
      >
        <div className="flex flex-col gap-0.5">
          <TierCheck item={data.tier1.regexCheck} />
          <TierCheck item={data.tier1.linkMismatch} />
          <TierCheck item={data.tier1.whitelistHit} />
        </div>
      </TierCard>

      {/* Tier 2: Domain, Metadata & ML */}
      <TierCard
        eyebrow="Tier 2 · Synchronous Analysis"
        title="Domain, Pattern & ML Analysis"
        icon={Server}
        delay={0.12}
        badge={<ExecutionBadge state={data.tier2.execution} />}
      >
        <div className="flex flex-col gap-0.5">
          <TierCheck item={data.tier2.domainIntel} />
          <TierCheck item={data.tier2.patternMl} />
        </div>
        <div className="mt-3 flex flex-col gap-1.5 border-t border-zp-outlineVariant pt-3">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs text-zp-textSecondary">Domain Age / Rep</span>
            <span
              className={`font-mono text-xs ${
                data.tier2.domainAge.includes("Suspicious")
                  ? "text-[#F87171]"
                  : data.tier2.domainAge === "Established"
                    ? "text-[#34D399]"
                    : "text-zp-textSecondary"
              }`}
            >
              {data.tier2.domainAge}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-xs text-zp-textSecondary">Header Auth</span>
            <span className="font-mono text-[11px] text-right text-zp-textSecondary">
              {data.tier2.headerAuthNote}
            </span>
          </div>
        </div>
      </TierCard>

      {/* Authoritative Fusion Decision Node */}
      <div className="relative">
        <div className="absolute left-5 top-full h-4 w-px bg-zp-outline" />
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zp-blue/30 bg-zp-container px-4 py-3">
          <div className="flex items-center gap-2.5">
            <GitBranch className="h-4 w-4 text-zp-blue" />
            <div>
              <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zp-blue">
                Fusion Engine
              </div>
              <div className="text-xs font-medium text-zp-textPrimary">
                Authoritative Risk Verdict
              </div>
            </div>
          </div>
          <VerdictBadge verdict={data.verdict} allowNotScanned />
        </div>
      </div>

      {/* Tier 3: Optional Advisory AI Explanation */}
      <TierCard
        eyebrow="Tier 3 · Optional Advisory (Background)"
        title="AI Semantic Explanation"
        icon={Brain}
        delay={0.2}
        glowing={data.tier3.execution === "completed"}
        hasConnector={false}
        badge={
          <div className="flex items-center gap-1.5 shrink-0">
            <ExecutionBadge
              state={data.tier3.execution}
              label={
                data.tier3.providerStatus === "disabled"
                  ? "disabled"
                  : data.tier3.providerStatus === "configuration_error"
                    ? "unconfigured"
                    : data.tier3.execution
              }
            />
          </div>
        }
      >
        {data.tier3.execution === "running" ? (
          <div className="flex items-center gap-2 py-2">
            <Loader2 className="h-3.5 w-3.5 text-zp-cyan animate-spin" />
            <span className="font-mono text-xs text-zp-textSecondary">
              Running optional AI explanation in background…
            </span>
          </div>
        ) : data.tier3.notice ? (
          <ProviderStatusNotice message={data.tier3.notice} />
        ) : data.tier3.execution === "completed" && (data.tier3.markers.length > 0 || data.tier3.reasoning) ? (
          <div className="flex flex-col gap-3">
            {data.tier3.providerName && (
              <div className="font-mono text-[11px] text-zp-textSecondary">
                Provider: {data.tier3.providerName}
                {data.tier3.modelName ? ` (${data.tier3.modelName})` : ""}
              </div>
            )}
            <div className="flex items-center gap-1.5">
              <Sparkles className="h-3 w-3 text-[#FBBF24]" />
              <span className="font-mono text-[10px] font-bold uppercase tracking-widest text-[#FBBF24]">
                Semantic Indicators
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {data.tier3.markers.map((marker, idx) => (
                <span
                  key={`${marker}-${idx}`}
                  className="rounded-md border border-zp-outlineVariant bg-zp-container px-2.5 py-1 font-mono text-[11px] text-zp-textPrimary"
                >
                  {marker}
                </span>
              ))}
            </div>

            {data.tier3.intentProfile.length > 0 && (
              <div className="flex flex-col gap-2 mt-1">
                {data.tier3.intentProfile.map((item) => (
                  <div key={item.label} className="flex flex-col gap-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] text-zp-textSecondary">
                        {item.label}
                      </span>
                      <span className="font-mono text-[11px] text-zp-textPrimary">
                        {item.value}%
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-zp-elevated">
                      <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: `${item.value}%` }}
                        transition={{ duration: 0.6 }}
                        className="h-full rounded-full"
                        style={{
                          backgroundColor:
                            item.value >= 70
                              ? "#F87171"
                              : item.value >= 30
                                ? "#FBBF24"
                                : "#34D399",
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : data.tier3.execution === "completed" ? (
          <span className="font-mono text-xs text-[#34D399]">
            AI explanation completed — no manipulative markers detected.
          </span>
        ) : (
          <span className="font-mono text-xs text-zp-textSecondary">
            Optional AI explanation stands ready when a scan runs.
          </span>
        )}
      </TierCard>
    </div>
  )
}
