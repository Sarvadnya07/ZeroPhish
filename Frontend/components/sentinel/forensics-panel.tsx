"use client"

import { useState } from "react"
import { motion, AnimatePresence } from "framer-motion"
import {
  Link2,
  ExternalLink,
  AlertCircle,
  FileWarning,
  ChevronDown,
  ChevronUp,
  Quote,
} from "lucide-react"
import type { ScanResult } from "@/lib/sentinel-data"

function SeverityBadge({ severity }: { severity: "low" | "medium" | "high" }) {
  const cfg =
    severity === "high"
      ? "border-[#F87171]/30 bg-[#F87171]/10 text-[#F87171]"
      : severity === "medium"
        ? "border-[#FBBF24]/30 bg-[#FBBF24]/10 text-[#FBBF24]"
        : "border-[#22D3EE]/30 bg-[#22D3EE]/10 text-[#22D3EE]"
  return (
    <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${cfg}`}>
      {severity}
    </span>
  )
}

export function ForensicsPanel({ data }: { data: ScanResult }) {
  const [urlsOpen, setUrlsOpen] = useState(true)
  const [evidenceOpen, setEvidenceOpen] = useState(true)
  const [excerptOpen, setExcerptOpen] = useState(false)

  if (
    data.urls.length === 0 &&
    data.evidence.length === 0 &&
    data.flaggedExcerpts.length === 0
  ) {
    return null
  }

  return (
    <div className="flex flex-col gap-4">
      <h2 className="font-mono text-[11px] font-bold uppercase tracking-widest text-zp-textSecondary px-1">
        Evidence &amp; Indicators
      </h2>

      {/* URL Inspector */}
      {data.urls.length > 0 && (
        <div className="rounded-xl border border-zp-outlineVariant bg-zp-surface overflow-hidden">
          <button
            type="button"
            onClick={() => setUrlsOpen(!urlsOpen)}
            className="flex w-full items-center justify-between p-4 text-left hover:bg-zp-container/40 transition-colors"
          >
            <div className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-zp-cyan" />
              <span className="text-sm font-semibold text-zp-textPrimary">
                URL Evidence
              </span>
              <span className="rounded-full border border-zp-outlineVariant bg-zp-container px-2 py-0.5 font-mono text-[10px] text-zp-textSecondary">
                {data.urls.filter((u) => u.suspicious).length} flagged
              </span>
            </div>
            {urlsOpen ? (
              <ChevronUp className="h-4 w-4 text-zp-textSecondary" />
            ) : (
              <ChevronDown className="h-4 w-4 text-zp-textSecondary" />
            )}
          </button>

          <AnimatePresence>
            {urlsOpen && (
              <motion.div
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2 }}
                className="overflow-hidden"
              >
                <div className="flex flex-col gap-2 px-4 pb-4">
                  {data.urls.map((url, i) => (
                    <div
                      key={i}
                      className={`rounded-lg border p-3 ${
                        url.suspicious
                          ? "border-[#F87171]/30 bg-[#F87171]/5"
                          : "border-zp-outlineVariant bg-zp-container/60"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex flex-col gap-1.5 min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[10px] uppercase text-zp-textSecondary w-12 shrink-0">
                              Visible
                            </span>
                            <span className="font-mono text-xs text-zp-textPrimary truncate">
                              {url.displayText}
                            </span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[10px] uppercase text-zp-textSecondary w-12 shrink-0">
                              Target
                            </span>
                            <span
                              className={`font-mono text-xs truncate ${
                                url.suspicious ? "text-[#F87171]" : "text-zp-cyan"
                              }`}
                            >
                              {url.actualUrl}
                            </span>
                          </div>
                        </div>
                        {url.suspicious ? (
                          <AlertCircle className="h-4 w-4 shrink-0 text-[#F87171]" />
                        ) : (
                          <ExternalLink className="h-3.5 w-3.5 shrink-0 text-zp-textSecondary" />
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}

      {/* Evidence Flags */}
      {data.evidence.length > 0 && (
        <div className="rounded-xl border border-zp-outlineVariant bg-zp-surface overflow-hidden">
          <button
            type="button"
            onClick={() => setEvidenceOpen(!evidenceOpen)}
            className="flex w-full items-center justify-between p-4 text-left hover:bg-zp-container/40 transition-colors"
          >
            <div className="flex items-center gap-2">
              <FileWarning className="h-4 w-4 text-[#FBBF24]" />
              <span className="text-sm font-semibold text-zp-textPrimary">
                Evidence Signals
              </span>
            </div>
            {evidenceOpen ? (
              <ChevronUp className="h-4 w-4 text-zp-textSecondary" />
            ) : (
              <ChevronDown className="h-4 w-4 text-zp-textSecondary" />
            )}
          </button>

          <AnimatePresence>
            {evidenceOpen && (
              <motion.div
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2 }}
                className="overflow-hidden"
              >
                <div className="flex flex-col gap-2 px-4 pb-4">
                  {data.evidence.map((item, i) => (
                    <div
                      key={i}
                      className="flex items-start justify-between gap-3 rounded-lg border border-zp-outlineVariant bg-zp-container/60 p-3"
                    >
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-zp-textSecondary">
                          {item.category}
                        </span>
                        <span className="text-xs text-zp-textPrimary">{item.label}</span>
                      </div>
                      <SeverityBadge severity={item.severity} />
                    </div>
                  ))}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}

      {/* Flagged Excerpts */}
      {data.flaggedExcerpts.length > 0 && (
        <div className="rounded-xl border border-zp-outlineVariant bg-zp-surface overflow-hidden">
          <button
            type="button"
            onClick={() => setExcerptOpen(!excerptOpen)}
            className="flex w-full items-center justify-between p-4 text-left hover:bg-zp-container/40 transition-colors"
          >
            <div className="flex items-center gap-2">
              <Quote className="h-4 w-4 text-zp-textSecondary" />
              <span className="text-sm font-semibold text-zp-textPrimary">
                Flagged Excerpts
              </span>
            </div>
            {excerptOpen ? (
              <ChevronUp className="h-4 w-4 text-zp-textSecondary" />
            ) : (
              <ChevronDown className="h-4 w-4 text-zp-textSecondary" />
            )}
          </button>

          <AnimatePresence>
            {excerptOpen && (
              <motion.div
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2 }}
                className="overflow-hidden"
              >
                <div className="flex flex-col gap-2 px-4 pb-4">
                  {data.flaggedExcerpts.map((excerpt, i) => (
                    <div
                      key={i}
                      className="rounded-lg border border-zp-outlineVariant border-l-2 border-l-[#F87171] bg-zp-container/60 px-3 py-2.5"
                    >
                      <p className="font-mono text-xs leading-relaxed text-zp-textSecondary">
                        {excerpt.split("**").map((part, j) =>
                          j % 2 === 1 ? (
                            <span key={j} className="text-zp-textPrimary font-semibold">
                              {part}
                            </span>
                          ) : (
                            <span key={j}>{part}</span>
                          )
                        )}
                      </p>
                    </div>
                  ))}
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}
    </div>
  )
}
