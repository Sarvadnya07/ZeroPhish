"use client"

import { motion } from "framer-motion"
import { HelpCircle, Shield, ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react"
import type { ScanPhase, ThreatLevel } from "@/lib/sentinel-data"

function getStateMeta(level: ThreatLevel, phase: ScanPhase) {
  if (phase === "idle" || level === "idle") {
    return {
      color: "#94A3B8",
      label: "NOT SCANNED",
      subtext: "Ready — awaiting email or page scan",
      Icon: Shield,
    }
  }
  switch (level) {
    case "safe":
      return {
        color: "#34D399",
        label: "SAFE",
        subtext: "Low risk based on completed signals",
        Icon: ShieldCheck,
      }
    case "warning":
      return {
        color: "#FBBF24",
        label: "SUSPICIOUS",
        subtext: "Anomalous indicators detected",
        Icon: AlertTriangle,
      }
    case "threat":
      return {
        color: "#F87171",
        label: "CRITICAL",
        subtext: "High-risk phishing signals detected",
        Icon: ShieldAlert,
      }
    case "unknown":
    default:
      return {
        color: "#94A3B8",
        label: "UNKNOWN",
        subtext: "Assessment could not be reliably resolved",
        Icon: HelpCircle,
      }
  }
}

interface ThreatGaugeProps {
  score: number | null
  level: ThreatLevel
  phase: ScanPhase
}

export function ThreatGauge({ score, level, phase }: ThreatGaugeProps) {
  const isIdle = phase === "idle" || level === "idle"
  const isScanning = phase === "scanning"
  const meta = getStateMeta(level, phase)
  const displayColor = isScanning ? "#22D3EE" : meta.color
  const circumference = 2 * Math.PI * 58
  const numericScore = score !== null && Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null
  const offset =
    isIdle || numericScore === null
      ? circumference
      : circumference - (numericScore / 100) * circumference

  const ShieldIcon = meta.Icon

  return (
    <div className="flex flex-col items-center gap-4 py-6 px-4">
      <div className="relative flex items-center justify-center">
        {/* Pulsing ring behind the gauge for critical completed scans */}
        {phase === "complete" && level === "threat" && (
          <div
            className="absolute inset-0 rounded-full animate-pulse-ring"
            style={{
              border: `2px solid ${displayColor}`,
              opacity: 0.3,
            }}
          />
        )}

        <svg
          width="160"
          height="160"
          viewBox="0 0 128 128"
          className="drop-shadow-lg"
          style={{
            filter: isIdle ? "none" : `drop-shadow(0 0 10px ${displayColor}33)`,
          }}
        >
          {/* Background track */}
          <circle
            cx="64"
            cy="64"
            r="58"
            fill="none"
            stroke="#1E293B"
            strokeWidth="6"
          />

          {/* Animated progress arc */}
          <motion.circle
            cx="64"
            cy="64"
            r="58"
            fill="none"
            stroke={displayColor}
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{
              strokeDashoffset: isScanning ? circumference * 0.6 : offset,
            }}
            transition={{
              duration: isScanning ? 1.5 : 1.0,
              ease: "easeInOut",
              repeat: isScanning ? Number.POSITIVE_INFINITY : 0,
              repeatType: "reverse",
            }}
            transform="rotate(-90 64 64)"
          />
        </svg>

        {/* Center content */}
        <div className="absolute flex flex-col items-center justify-center">
          <motion.div
            animate={
              isScanning
                ? { rotate: 360, scale: [1, 1.08, 1] }
                : { rotate: 0, scale: 1 }
            }
            transition={
              isScanning
                ? {
                    rotate: { duration: 3, repeat: Number.POSITIVE_INFINITY, ease: "linear" },
                    scale: { duration: 1.5, repeat: Number.POSITIVE_INFINITY },
                  }
                : { duration: 0.3 }
            }
          >
            <ShieldIcon className="h-7 w-7" style={{ color: displayColor }} />
          </motion.div>

          <motion.span
            className="mt-1 font-mono text-3xl font-bold"
            style={{ color: displayColor }}
            initial={{ opacity: 0, scale: 0.8 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.3 }}
          >
            {isIdle || numericScore === null ? "—" : numericScore}
          </motion.span>

          {isScanning && (
            <span className="mt-0.5 font-mono text-[10px] tracking-wider text-zp-cyan">
              {numericScore !== null ? "PRELIMINARY" : "SCANNING"}
            </span>
          )}
        </div>
      </div>

      {/* Threat label & explanation */}
      <div className="flex flex-col items-center gap-1.5 text-center">
        <div className="flex items-center gap-2 rounded-full border border-zp-outlineVariant bg-zp-container px-3 py-1">
          <span
            className="h-2 w-2 rounded-full"
            style={{ backgroundColor: displayColor }}
          />
          <span
            className="font-mono text-xs font-semibold tracking-widest"
            style={{ color: displayColor }}
          >
            {isScanning ? "SCANNING" : meta.label}
          </span>
        </div>
        <p className="text-xs text-zp-textSecondary">
          {isScanning ? "Running layered analysis..." : meta.subtext}
        </p>
      </div>
    </div>
  )
}
