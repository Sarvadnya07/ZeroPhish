"use client";

import React from "react";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  HelpCircle,
  Clock,
  Info,
} from "lucide-react";
import { BRAND_TOKENS, normalizeVerdictKey, VERDICT_TOKENS, type VerdictTokenKey } from "@/lib/design-tokens";

export function BrandMark({
  subtitle = BRAND_TOKENS.subtitle,
  compact = false,
}: {
  subtitle?: string;
  compact?: boolean;
}) {
  return (
    <div className="flex items-center gap-3">
      <div
        className={`${compact ? "h-8 w-8 rounded-lg" : "h-9 w-9 rounded-xl"} border border-zp-cyan/30 bg-zp-container flex items-center justify-center shadow-sm`}
      >
        <Shield aria-hidden="true" className={`${compact ? "h-4 w-4" : "h-5 w-5"} text-zp-cyan`} />
      </div>
      <div>
        <div className="text-sm font-bold text-zp-textPrimary tracking-tight">{BRAND_TOKENS.name}</div>
        {subtitle && <div className="text-[11px] text-zp-textSecondary">{subtitle}</div>}
      </div>
    </div>
  );
}

const VERDICT_STYLES: Record<
  VerdictTokenKey,
  { badgeClass: string; Icon: React.ElementType }
> = {
  SAFE: {
    badgeClass: "border-[#34D399]/30 bg-[#34D399]/10 text-[#34D399]",
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    badgeClass: "border-[#FBBF24]/30 bg-[#FBBF24]/10 text-[#FBBF24]",
    Icon: AlertTriangle,
  },
  CRITICAL: {
    badgeClass: "border-[#F87171]/30 bg-[#F87171]/10 text-[#F87171]",
    Icon: ShieldAlert,
  },
  UNKNOWN: {
    badgeClass: "border-[#94A3B8]/30 bg-[#94A3B8]/10 text-[#94A3B8]",
    Icon: HelpCircle,
  },
  NOT_SCANNED: {
    badgeClass: "border-[#94A3B8]/30 bg-[#94A3B8]/10 text-[#94A3B8]",
    Icon: Clock,
  },
};

export function VerdictBadge({
  verdict,
  allowNotScanned = false,
  className = "",
}: {
  verdict?: string | null;
  allowNotScanned?: boolean;
  className?: string;
}) {
  const key = normalizeVerdictKey(verdict, { allowNotScanned });
  const token = VERDICT_TOKENS[key];
  const { badgeClass, Icon } = VERDICT_STYLES[key];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide ${badgeClass} ${className}`}
    >
      <Icon aria-hidden="true" className="h-3 w-3 shrink-0" />
      <span>{token.label}</span>
    </span>
  );
}

export function ProviderStatusNotice({
  message,
  title = "AI Explanation Status",
}: {
  message: string;
  title?: string;
}) {
  return (
    <div
      role="status"
      className="flex items-start gap-2.5 rounded-lg border border-zp-outlineVariant bg-zp-container/70 px-3 py-2.5 text-xs text-zp-textSecondary"
    >
      <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zp-blue" />
      <div className="space-y-0.5">
        <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zp-textPrimary">
          {title}
        </div>
        <p className="leading-relaxed text-zp-textSecondary">{message}</p>
      </div>
    </div>
  );
}

export function ConnectionStatus({ status }: { status: "online" | "offline" | "connecting" }) {
  const cfg =
    status === "online"
      ? {
          dotClass: "bg-[#34D399]",
          pulse: true,
          textClass: "text-[#34D399]",
          label: "LIVE · ONLINE",
        }
      : status === "connecting"
        ? {
            dotClass: "bg-[#FBBF24]",
            pulse: true,
            textClass: "text-[#FBBF24]",
            label: "CONNECTING",
          }
        : {
            dotClass: "bg-[#94A3B8]",
            pulse: false,
            textClass: "text-[#94A3B8]",
            label: "OFFLINE",
          };

  return (
    <div className="inline-flex items-center gap-2 rounded-full border border-zp-outlineVariant bg-zp-container px-3 py-1">
      <span className="relative flex h-2 w-2">
        {cfg.pulse && (
          <span
            className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-75 ${cfg.dotClass}`}
          />
        )}
        <span className={`relative inline-flex h-2 w-2 rounded-full ${cfg.dotClass}`} />
      </span>
      <span className={`font-mono text-[11px] font-medium tracking-wider ${cfg.textClass}`}>
        {cfg.label}
      </span>
    </div>
  );
}
