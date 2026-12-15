"use client";
import React, { useState } from "react";
import { useAuth } from "@/lib/auth-context";
import { api } from "@/lib/api";
import { redactSecrets } from "@/lib/diagnostics";
import { Search, FileScan, UploadCloud, FileIcon, Loader2, AlertTriangle, Info } from "lucide-react";

export default function ScannerPage() {
  const { token } = useAuth();
  const [file, setFile] = useState<File | null>(null);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setResult(null);
      setError(null);
    }
  };

  const handleScan = async () => {
    if (!file || !token) return;
    setScanning(true);
    setError(null);

    try {
      const data = await api.email.scanEml(file, token);
      setResult(data);
    } catch (err: any) {
      setError(redactSecrets(err?.message || "Failed to scan file"));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-xl font-bold text-zp-textPrimary flex items-center gap-2">
          <FileScan className="w-5 h-5 text-zp-cyan" /> EML Scanner
        </h1>
        <p className="text-sm text-zp-textSecondary mt-0.5">
          Deep inspection of raw .eml files: SPF/DKIM/DMARC headers, static attachment triage, and URLs.
        </p>
      </div>

      <div className="rounded-xl border border-zp-outlineVariant bg-zp-container/60 px-4 py-3 flex items-center gap-2.5 text-xs text-zp-textSecondary">
        <Info className="w-4 h-4 text-zp-blue shrink-0" />
        <span>Static metadata &amp; header triage only — attachment inspection is not a dynamic malware sandbox.</span>
      </div>

      <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl p-6">
        <div className="flex flex-col items-center justify-center p-10 border-2 border-dashed border-zp-outline rounded-xl bg-zp-container/50">
          <UploadCloud className="w-10 h-10 text-zp-cyan mb-4" />
          <p className="text-sm text-zp-textPrimary font-medium mb-1">Upload a raw .eml file</p>
          <p className="text-xs text-zp-textSecondary mb-6">Max size 10MB</p>

          <input
            type="file"
            id="eml-upload"
            accept=".eml"
            className="hidden"
            onChange={handleFileChange}
          />
          <label
            htmlFor="eml-upload"
            className="bg-zp-container border border-zp-outline hover:border-zp-cyan text-zp-textPrimary px-4 py-2 rounded-lg text-sm cursor-pointer transition-colors"
          >
            {file ? file.name : "Select File"}
          </label>
        </div>

        <div className="mt-6 flex justify-end">
          <button
            disabled={!file || scanning}
            onClick={handleScan}
            className="bg-zp-cyan text-zp-bg px-6 py-2 rounded-lg text-sm font-semibold hover:bg-zp-cyan/90 disabled:opacity-50 transition-colors flex items-center gap-2"
          >
            {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            {scanning ? "Scanning..." : "Run Deep Scan"}
          </button>
        </div>

        {error && (
          <div className="mt-4 p-4 rounded-lg bg-[#F87171]/10 border border-[#F87171]/30 text-[#F87171] text-sm">
            Error: {error}
          </div>
        )}
      </div>

      {result && (
        <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl overflow-hidden">
          <div className="border-b border-zp-outlineVariant px-6 py-4">
            <h2 className="text-base font-semibold text-zp-textPrimary">Scan Results</h2>
          </div>

          <div className="p-6 space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1">
                <p className="text-xs text-zp-textSecondary">Sender</p>
                <p className="text-sm text-zp-textPrimary font-mono">{result.sender}</p>
              </div>
              <div className="space-y-1">
                <p className="text-xs text-zp-textSecondary">Subject</p>
                <p className="text-sm text-zp-textPrimary">{result.subject}</p>
              </div>
            </div>

            <div className="border-t border-zp-outlineVariant pt-6">
              <h3 className="text-sm font-semibold text-zp-textPrimary mb-4">Authentication (SPF / DKIM / DMARC)</h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                {["spf", "dkim", "dmarc"].map(proto => {
                  const val = result.auth_results?.[proto] ?? "none";
                  return (
                    <div key={proto} className="bg-zp-container border border-zp-outlineVariant rounded-lg p-3 flex items-center justify-between">
                      <span className="text-xs font-semibold text-zp-textSecondary uppercase font-mono">{proto}</span>
                      <span className={`text-xs font-bold font-mono px-2 py-0.5 rounded uppercase ${
                        val === "pass"
                          ? "bg-[#34D399]/15 text-[#34D399] border border-[#34D399]/30"
                          : val === "fail" || val === "softfail"
                            ? "bg-[#F87171]/15 text-[#F87171] border border-[#F87171]/30"
                            : "bg-[#94A3B8]/15 text-[#94A3B8] border border-[#94A3B8]/30"
                      }`}>
                        {val}
                      </span>
                    </div>
                  );
                })}
              </div>
              {result.auth_results?.score_penalty > 0 && (
                <p className="mt-2 text-xs text-[#F87171] flex items-center gap-1">
                  <AlertTriangle className="w-3 h-3" />
                  Authentication failure adds +{result.auth_results.score_penalty} to threat score.
                </p>
              )}
            </div>

            {result.attachments?.length > 0 && (
              <div className="border-t border-zp-outlineVariant pt-6">
                <h3 className="text-sm font-semibold text-zp-textPrimary mb-4">
                  Attachments ({result.attachments.length})
                </h3>
                <div className="space-y-2">
                  {result.attachments.map((att: any, i: number) => (
                    <div key={i} className="bg-zp-container border border-zp-outlineVariant rounded-lg p-3 flex items-center justify-between gap-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <FileIcon className="w-5 h-5 text-zp-textSecondary shrink-0" />
                        <div className="min-w-0">
                          <p className="text-sm text-zp-textPrimary truncate font-mono">{att.filename}</p>
                          <p className="text-xs text-zp-textSecondary font-mono">
                            {(att.size_bytes / 1024).toFixed(1)} KB · {att.content_type}
                          </p>
                        </div>
                      </div>
                      <div className="flex flex-col items-end shrink-0">
                        <span className={`text-xs font-bold font-mono px-2 py-0.5 rounded uppercase ${
                          att.risk_level === "dangerous"
                            ? "bg-[#F87171]/15 text-[#F87171] border border-[#F87171]/30"
                            : att.risk_level === "suspicious"
                              ? "bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/30"
                              : "bg-[#34D399]/15 text-[#34D399] border border-[#34D399]/30"
                        }`}>
                          {att.risk_level}
                        </span>
                        {att.risk_reason && <span className="text-[11px] text-zp-textSecondary mt-1">{att.risk_reason}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
