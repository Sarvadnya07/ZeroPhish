"use client"

import { motion, AnimatePresence } from "framer-motion"
import { Terminal } from "lucide-react"
import type { ScanPhase } from "@/lib/sentinel-data"

const PHASE_MESSAGES: Record<ScanPhase, string> = {
  idle: "Ready — awaiting email or page scan.",
  scanning: "Layered analysis in progress...",
  complete: "Analysis complete.",
}

export function StatusTicker({ phase }: { phase: ScanPhase }) {
  const message = PHASE_MESSAGES[phase]

  return (
    <div
      role="status"
      aria-live="polite"
      className="flex items-center gap-2 rounded-lg border border-zp-outlineVariant bg-zp-container px-3 py-2"
      suppressHydrationWarning
    >
      <Terminal className="h-3.5 w-3.5 shrink-0 text-zp-cyan" />
      <div className="relative overflow-hidden flex-1 h-4">
        <AnimatePresence mode="wait">
          <motion.span
            key={message}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.2 }}
            className="absolute inset-0 font-mono text-xs text-zp-textPrimary whitespace-nowrap"
          >
            {message}
          </motion.span>
        </AnimatePresence>
      </div>
      {phase === "scanning" && (
        <span className="h-2 w-2 shrink-0 rounded-full bg-zp-cyan animate-glow-pulse" />
      )}
    </div>
  )
}
