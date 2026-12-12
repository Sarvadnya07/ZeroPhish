"use client"

import { motion, AnimatePresence } from "framer-motion"
import { Terminal } from "lucide-react"
import type { ScanPhase } from "@/lib/sentinel-data"

// Reports only what the UI actually knows (the scan phase). It previously cycled
// through scripted lines ("Querying WHOIS database...", "Running Gemini Semantic
// Analysis...") on a timer regardless of what the backend was doing, which
// presented fabricated progress as real analysis steps.
const PHASE_MESSAGES: Record<ScanPhase, string> = {
  idle: "ZeroPhish standing by...",
  scanning: "Analysis in progress...",
  complete: "Analysis complete.",
}

export function StatusTicker({ phase }: { phase: ScanPhase }) {
  const message = PHASE_MESSAGES[phase]

  return (
    <div role="status" aria-live="polite" className="flex items-center gap-2 rounded-md border border-[hsl(187,100%,47%)]/10 bg-[hsl(0,0%,5%)] px-3 py-2" suppressHydrationWarning>
      <Terminal className="h-3.5 w-3.5 shrink-0 text-[#00F0FF]" />
      <div className="relative overflow-hidden flex-1 h-4">
        <AnimatePresence mode="wait">
          <motion.span
            key={message}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ duration: 0.25 }}
            className="absolute inset-0 font-mono text-xs text-[#00F0FF]/80 whitespace-nowrap"
          >
            {message}
          </motion.span>
        </AnimatePresence>
      </div>
      {phase === "scanning" && (
        <span className="h-2 w-2 shrink-0 rounded-full bg-[#00F0FF] animate-glow-pulse" />
      )}
    </div>
  )
}
