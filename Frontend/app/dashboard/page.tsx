"use client";
import React, { useEffect, useState } from "react";
import { useAuth } from "@/lib/auth-context";
import { api } from "@/lib/api";
import { normalizeScanHistory } from "@/lib/dashboard-history";
import { VerdictBadge } from "@/components/shared/status-primitives";
import { ShieldCheck, ShieldAlert, Zap, TrendingUp, Clock } from "lucide-react";
import dynamic from "next/dynamic";

const SentinelContent = dynamic(
  () => import("@/components/sentinel/sentinel-panel").then(m => ({ default: m.SentinelPanel ?? m.default })),
  { ssr: false, loading: () => <PanelSkeleton /> }
);

function PanelSkeleton() {
  return (
    <div className="flex items-center justify-center h-64">
      <div className="w-8 h-8 border-2 border-zp-cyan border-t-transparent rounded-full animate-spin" />
    </div>
  );
}

function StatCard({
  label, value, sub, icon: Icon, iconBg, iconColor,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
  iconBg: string;
  iconColor: string;
}) {
  return (
    <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl p-5 flex items-start gap-4">
      <div className={`w-10 h-10 rounded-lg ${iconBg} flex items-center justify-center flex-shrink-0 border border-zp-outlineVariant`}>
        <Icon className={`w-5 h-5 ${iconColor}`} />
      </div>
      <div className="min-w-0">
        <div className="text-2xl font-bold text-zp-textPrimary font-mono">{value}</div>
        <div className="text-xs text-zp-textSecondary font-medium mt-0.5">{label}</div>
        {sub && <div className="text-[11px] text-zp-textSecondary/80 mt-0.5">{sub}</div>}
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const { token, user } = useAuth();
  const [riskScore, setRiskScore] = useState<number | null>(null);
  const [scanHistory, setScanHistory] = useState<any[]>([]);

  useEffect(() => {
    if (!token) return;
    Promise.allSettled([
      api.analytics.riskScore(token),
      api.analytics.history(token),
    ]).then(([rs, sh]) => {
      if (rs.status === "fulfilled") setRiskScore(rs.value.risk_score);
      if (sh.status === "fulfilled") setScanHistory(normalizeScanHistory(sh.value));
    });
  }, [token]);

  const criticalCount = scanHistory.filter(s => s.verdict === "CRITICAL").length;
  const lastScan = scanHistory[0];

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold text-zp-textPrimary">Live Sentinel</h1>
        <p className="text-sm text-zp-textSecondary mt-0.5">
          Analyze suspicious emails through layered detection and inspect the signals behind every verdict.
        </p>
      </div>

      {/* Personal stats row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Personal Risk Score"
          value={riskScore !== null ? `${riskScore.toFixed(1)}` : "—"}
          sub="Rolling avg of your scans"
          icon={TrendingUp}
          iconBg="bg-zp-container"
          iconColor={riskScore !== null && riskScore >= 50 ? "text-[#F87171]" : "text-zp-cyan"}
        />
        <StatCard
          label="Total Scans"
          value={scanHistory.length}
          sub={`${user?.scan_count ?? 0} lifetime`}
          icon={Zap}
          iconBg="bg-zp-container"
          iconColor="text-zp-blue"
        />
        <StatCard
          label="Critical Detections"
          value={criticalCount}
          sub="In your history"
          icon={ShieldAlert}
          iconBg="bg-zp-container"
          iconColor={criticalCount > 0 ? "text-[#F87171]" : "text-zp-textSecondary"}
        />
        <StatCard
          label="Last Scan"
          value={lastScan ? <VerdictBadge verdict={lastScan.verdict} /> : "—"}
          sub={lastScan ? new Date(lastScan.timestamp).toLocaleTimeString() : "No scans yet"}
          icon={Clock}
          iconBg="bg-zp-container"
          iconColor="text-[#34D399]"
        />
      </div>

      {/* Main sentinel panel */}
      <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl p-5">
        <SentinelContent />
      </div>

      {/* Recent scan history / empty state */}
      <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl overflow-hidden">
        <div className="border-b border-zp-outlineVariant px-5 py-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zp-textPrimary">Recent Scan History</h2>
          <span className="font-mono text-[11px] text-zp-textSecondary">
            {scanHistory.length > 0 ? `${Math.min(scanHistory.length, 10)} shown` : "Empty"}
          </span>
        </div>
        {scanHistory.length > 0 ? (
          <div className="divide-y divide-zp-outlineVariant">
            {scanHistory.slice(0, 10).map((s: any, i) => (
              <div key={s.scan_id || i} className="px-5 py-3 flex items-center gap-3 text-sm">
                <VerdictBadge verdict={s.verdict} />
                <span className="text-zp-textPrimary font-mono text-xs truncate">{s.sender_domain || "—"}</span>
                <span className="ml-auto font-mono text-zp-textSecondary text-xs">
                  {typeof s.final_score === "number" ? s.final_score.toFixed(1) : "—"}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <div className="px-5 py-10 text-center">
            <ShieldCheck className="mx-auto h-8 w-8 text-zp-textSecondary" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium text-zp-textPrimary">No scans yet</p>
            <p className="mt-1 text-xs text-zp-textSecondary">
              Your recent scan history will appear here after your first scan.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
