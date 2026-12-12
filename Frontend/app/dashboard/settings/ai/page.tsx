"use client";

import React, { useEffect, useState, useCallback } from "react";
import { useAuth } from "@/lib/auth-context";
import { api } from "@/lib/api";
import {
  KeyRound, CheckCircle2, AlertTriangle, ShieldAlert, Trash2,
  RefreshCw, Sparkles, Lock, Eye, EyeOff, Plus, Info,
} from "lucide-react";

interface ProviderCatalogItem {
  id: string;
  display_name: string;
  default_base_url?: string | null;
  requires_custom_base_url: boolean;
  api_platform_note: string;
  default_models: string[];
  capabilities: {
    structured_output: boolean;
    vision: boolean;
    streaming: boolean;
    model_discovery: boolean;
  };
}

interface CredentialItem {
  id: string;
  provider: string;
  label: string;
  base_url?: string | null;
  selected_model?: string | null;
  masked_key: string;
  status: string;
  last_error_code?: string | null;
  last_error_message?: string | null;
}

interface SemanticPreferences {
  external_ai_enabled: boolean;
  redact_pii: boolean;
  mode: "manual" | "automatic";
  primary_credential_id?: string | null;
  primary_model?: string | null;
  fallback_order: string[];
  max_input_chars: number;
  timeout_sec: number;
  privacy_notice: string;
}

const FALLBACK_CATALOG: ProviderCatalogItem[] = [
  {
    id: "gemini",
    display_name: "Google Gemini",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key in Google AI Studio. Consumer Gemini Advanced plans are not API keys.",
    default_models: ["gemini-3.8-flash", "gemini-4-hydrogen", "gemini-3.5-flash-lite"],
    capabilities: { structured_output: true, vision: true, streaming: true, model_discovery: true },
  },
  {
    id: "openai",
    display_name: "OpenAI",
    default_base_url: "https://api.openai.com/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at platform.openai.com. ChatGPT Plus/Pro subscriptions are not API keys.",
    default_models: ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
    capabilities: { structured_output: true, vision: true, streaming: true, model_discovery: true },
  },
  {
    id: "anthropic",
    display_name: "Anthropic Claude",
    default_base_url: "https://api.anthropic.com",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at console.anthropic.com. Claude Pro subscriptions are not API keys.",
    default_models: ["claude-3-5-haiku-latest", "claude-3-7-sonnet-latest", "claude-sonnet-4-0"],
    capabilities: { structured_output: false, vision: true, streaming: true, model_discovery: true },
  },
  {
    id: "groq",
    display_name: "Groq",
    default_base_url: "https://api.groq.com/openai/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at console.groq.com.",
    default_models: ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "openrouter",
    display_name: "OpenRouter",
    default_base_url: "https://openrouter.ai/api/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at openrouter.ai/keys.",
    default_models: ["openai/gpt-4o-mini", "anthropic/claude-3.5-haiku", "google/gemini-2.5-flash"],
    capabilities: { structured_output: true, vision: true, streaming: true, model_discovery: true },
  },
  {
    id: "deepseek",
    display_name: "DeepSeek",
    default_base_url: "https://api.deepseek.com/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at platform.deepseek.com.",
    default_models: ["deepseek-chat", "deepseek-reasoner"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "mistral",
    display_name: "Mistral AI",
    default_base_url: "https://api.mistral.ai/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at console.mistral.ai.",
    default_models: ["mistral-small-latest", "mistral-large-latest"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "together",
    display_name: "Together AI",
    default_base_url: "https://api.together.xyz/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at api.together.xyz.",
    default_models: ["meta-llama/Llama-3.3-70B-Instruct-Turbo", "Qwen/Qwen2.5-72B-Instruct-Turbo"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "fireworks",
    display_name: "Fireworks AI",
    default_base_url: "https://api.fireworks.ai/inference/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at fireworks.ai.",
    default_models: ["accounts/fireworks/models/llama-v3p3-70b-instruct"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "cerebras",
    display_name: "Cerebras",
    default_base_url: "https://api.cerebras.ai/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at cloud.cerebras.ai.",
    default_models: ["llama-3.3-70b", "llama3.1-8b"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "xai",
    display_name: "xAI (Grok)",
    default_base_url: "https://api.x.ai/v1",
    requires_custom_base_url: false,
    api_platform_note: "Create an API key at console.x.ai.",
    default_models: ["grok-2-latest", "grok-beta"],
    capabilities: { structured_output: true, vision: false, streaming: true, model_discovery: true },
  },
  {
    id: "custom",
    display_name: "Custom OpenAI-Compatible Provider",
    requires_custom_base_url: true,
    api_platform_note: "Provide a public HTTPS OpenAI-compatible base URL (internal/private destinations blocked by SSRF policy).",
    default_models: [],
    capabilities: { structured_output: true, vision: false, streaming: false, model_discovery: true },
  },
];

const FIELD_CLASS =
  "w-full rounded-lg bg-zinc-800 border border-zinc-700 px-3 py-2 text-sm text-white placeholder-zinc-500 focus:outline-none focus:border-cyan-500";

const FIELD_STYLE: React.CSSProperties = {
  colorScheme: "dark",
  backgroundColor: "#27272a",
  color: "#ffffff",
};

function formatApiError(e: any, fallback: string): string {
  const msg = e?.message || fallback;
  if (e?.status === 404 || msg === "Not Found") {
    return "BYOK API endpoint returned 404 (Not Found). Restart the ZeroPhish Backend server on port 8001 so the /api/v1/ai routes are active.";
  }
  return msg;
}

export default function AIProvidersSettingsPage() {
  const { token } = useAuth();
  const [catalog, setCatalog] = useState<ProviderCatalogItem[]>(FALLBACK_CATALOG);
  const [credentials, setCredentials] = useState<CredentialItem[]>([]);
  const [prefs, setPrefs] = useState<SemanticPreferences | null>(null);
  const [usage, setUsage] = useState<{ total_requests: number; total_tokens: number; recent_logs: any[] } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Add provider form
  const [provider, setProvider] = useState("gemini");
  const [label, setLabel] = useState("Primary Key");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [baseUrl, setBaseUrl] = useState("");
  const [selectedModel, setSelectedModel] = useState("gemini-3.8-flash");
  const [discoveredModels, setDiscoveredModels] = useState<string[]>([]);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; status: string; message: string } | null>(null);
  const [saving, setSaving] = useState(false);

  const loadAll = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const [catRes, credRes, prefRes, usageRes] = await Promise.all([
        api.ai.catalog(token),
        api.ai.listCredentials(token),
        api.ai.getPreferences(token),
        api.ai.usage(token),
      ]);
      if (catRes?.providers?.length) {
        setCatalog(catRes.providers);
      }
      setCredentials(credRes || []);
      setPrefs(prefRes);
      setUsage(usageRes);
    } catch (e: any) {
      setError(formatApiError(e, "Failed to load AI provider settings."));
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const activeCatalogEntry = catalog.find((p) => p.id === provider);
  const modelOptions = discoveredModels.length > 0 ? discoveredModels : (activeCatalogEntry?.default_models || []);

  async function handleTestNewConnection() {
    if (!token || !apiKey.trim()) {
      setTestResult({ ok: false, status: "validation_error", message: "Enter an API key first." });
      return;
    }
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.ai.testConnection(
        {
          provider,
          api_key: apiKey.trim(),
          base_url: activeCatalogEntry?.requires_custom_base_url ? baseUrl.trim() : undefined,
        },
        token,
      );
      setTestResult({ ok: res.ok, status: res.status, message: res.message });
      if (Array.isArray(res.models) && res.models.length > 0) {
        const ids = res.models.map((m: any) => m.id);
        setDiscoveredModels(ids);
        if (!selectedModel) setSelectedModel(ids[0]);
      }
    } catch (e: any) {
      setTestResult({ ok: false, status: "error", message: formatApiError(e, "Connection test failed.") });
    } finally {
      setTesting(false);
    }
  }

  async function handleSaveCredential(e: React.FormEvent) {
    e.preventDefault();
    if (!token || !apiKey.trim()) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await api.ai.createCredential(
        {
          provider,
          label: label.trim() || provider,
          api_key: apiKey.trim(),
          base_url: activeCatalogEntry?.requires_custom_base_url ? baseUrl.trim() : undefined,
          selected_model: selectedModel.trim() || modelOptions[0] || undefined,
          verify_on_save: true,
        },
        token,
      );
      setApiKey("");
      setTestResult(null);
      setNotice("Provider credential encrypted and saved.");
      await loadAll();
    } catch (err: any) {
      setError(formatApiError(err, "Failed to save credential."));
    } finally {
      setSaving(false);
    }
  }

  async function handleVerifyExisting(id: string) {
    if (!token) return;
    setError(null);
    try {
      const res = await api.ai.testConnection({ credential_id: id }, token);
      setNotice(res.message);
      await loadAll();
    } catch (e: any) {
      setError(formatApiError(e, "Verification failed."));
    }
  }

  async function handleDeleteCredential(id: string) {
    if (!token) return;
    setError(null);
    try {
      await api.ai.deleteCredential(id, token);
      setNotice("Credential revoked and deleted.");
      await loadAll();
    } catch (e: any) {
      setError(formatApiError(e, "Failed to delete credential."));
    }
  }

  async function handleSavePreferences(patch: Partial<SemanticPreferences>) {
    if (!token || !prefs) return;
    setError(null);
    try {
      const updated = await api.ai.updatePreferences(patch, token);
      setPrefs(updated);
      setNotice("Semantic analysis preferences updated.");
    } catch (e: any) {
      setError(formatApiError(e, "Failed to update preferences."));
    }
  }

  function statusBadge(status: string) {
    if (status === "verified") {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-emerald-500/15 text-emerald-400 border border-emerald-500/20">
          <CheckCircle2 className="w-3 h-3" /> Verified
        </span>
      );
    }
    if (status === "authentication_failed" || status === "quota_exceeded") {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-red-500/15 text-red-400 border border-red-500/20">
          <ShieldAlert className="w-3 h-3" /> {status.replace("_", " ")}
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-amber-500/15 text-amber-400 border border-amber-500/20">
        <AlertTriangle className="w-3 h-3" /> {status.replace("_", " ")}
      </span>
    );
  }

  if (loading) {
    return (
      <div className="p-8 flex items-center justify-center">
        <div className="w-7 h-7 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6 text-zinc-100">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-white">
            <KeyRound className="w-6 h-6 text-cyan-400" /> AI Provider Settings (BYOK)
          </h1>
          <p className="text-sm text-zinc-400 mt-1">
            Configure encrypted Bring-Your-Own-Key credentials for semantic phishing analysis.
            Deterministic Tier 1 &amp; Tier 2 detection always operates even without an external LLM key.
          </p>
        </div>
        <button
          type="button"
          onClick={loadAll}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-zinc-200"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {/* Important API Key vs Consumer Subscription & Privacy Notice */}
      <div className="rounded-xl border border-amber-500/25 bg-amber-500/10 p-4 text-sm text-amber-200 space-y-1.5">
        <div className="font-semibold flex items-center gap-2 text-amber-300">
          <Info className="w-4 h-4" /> API Platform Key &amp; Data Privacy Notice
        </div>
        <p className="text-xs text-amber-100/90">
          Consumer subscriptions (ChatGPT Plus/Pro, Claude Pro, Gemini Advanced) are <strong>not</strong> API keys.
          Enter an API key from your provider&apos;s developer platform. Keys are encrypted server-side with AES-256-GCM
          and are never stored in browser local storage or the Chrome extension.
        </p>
        {prefs?.privacy_notice && (
          <p className="text-xs text-amber-100/80">{prefs.privacy_notice}</p>
        )}
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3.5 text-sm text-red-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-sm text-emerald-300">{notice}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Configured Providers */}
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 space-y-4">
          <h2 className="text-lg font-semibold text-white">Configured Providers</h2>
          {credentials.length === 0 ? (
            <p className="text-sm text-zinc-500">No BYOK credentials configured yet.</p>
          ) : (
            <div className="space-y-3">
              {credentials.map((cred) => (
                <div key={cred.id} className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-sm text-white">
                        {cred.label} <span className="text-xs text-zinc-400">({cred.provider})</span>
                      </div>
                      <div className="text-xs text-zinc-400 font-mono">{cred.masked_key} · {cred.selected_model || "default model"}</div>
                    </div>
                    {statusBadge(cred.status)}
                  </div>
                  {cred.last_error_message && (
                    <p className="text-xs text-red-300 bg-red-500/10 border border-red-500/20 rounded-lg p-2">
                      {cred.last_error_message}
                    </p>
                  )}
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => handleVerifyExisting(cred.id)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-zinc-200"
                    >
                      <RefreshCw className="w-3 h-3" /> Test
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteCredential(cred.id)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs bg-red-500/15 hover:bg-red-500/25 border border-red-500/20 text-red-300"
                    >
                      <Trash2 className="w-3 h-3" /> Revoke
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Add Provider Form */}
        <form onSubmit={handleSaveCredential} className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2 text-white">
            <Plus className="w-4 h-4 text-cyan-400" /> Add Provider Credential
          </h2>

          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1.5">Provider</label>
            <select
              value={provider}
              onChange={(e) => {
                const next = e.target.value;
                setProvider(next);
                setDiscoveredModels([]);
                const entry = catalog.find((p) => p.id === next);
                setSelectedModel(entry?.default_models?.[0] || "");
                setTestResult(null);
              }}
              style={FIELD_STYLE}
              className={FIELD_CLASS}
            >
              {catalog.map((p) => (
                <option key={p.id} value={p.id} style={{ backgroundColor: "#18181b", color: "#ffffff" }}>
                  {p.display_name}
                </option>
              ))}
            </select>
            {activeCatalogEntry && (
              <p className="text-[11px] text-zinc-400 mt-1.5">{activeCatalogEntry.api_platform_note}</p>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Label</label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                required
                style={FIELD_STYLE}
                className={FIELD_CLASS}
                placeholder="Work Gemini Key"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">API Key</label>
              <div className="relative">
                <input
                  type={showApiKey ? "text" : "password"}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  required
                  style={FIELD_STYLE}
                  className={`${FIELD_CLASS} font-mono pr-9`}
                  placeholder="Paste platform API key"
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey((v) => !v)}
                  aria-label={showApiKey ? "Hide API key" : "Show API key"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
                >
                  {showApiKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>

          {activeCatalogEntry?.requires_custom_base_url && (
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Base URL (HTTPS public endpoint)</label>
              <input
                type="url"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                required
                style={FIELD_STYLE}
                className={FIELD_CLASS}
                placeholder="https://api.example.com/v1"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1.5">Model</label>
            <div className="flex flex-col sm:flex-row gap-2">
              <select
                value={modelOptions.includes(selectedModel) ? selectedModel : ""}
                onChange={(e) => setSelectedModel(e.target.value)}
                style={FIELD_STYLE}
                className={`${FIELD_CLASS} flex-1`}
              >
                <option value="" style={{ backgroundColor: "#18181b", color: "#a1a1aa" }}>
                  Select model (or test to discover)
                </option>
                {modelOptions.map((m) => (
                  <option key={m} value={m} style={{ backgroundColor: "#18181b", color: "#ffffff" }}>
                    {m}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={selectedModel}
                onChange={(e) => setSelectedModel(e.target.value)}
                placeholder="or custom model ID"
                style={FIELD_STYLE}
                className={`${FIELD_CLASS} sm:w-48`}
              />
            </div>
          </div>

          {testResult && (
            <div className={`rounded-lg p-2.5 text-xs border ${
              testResult.ok
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                : "bg-red-500/10 border-red-500/30 text-red-300"
            }`}>
              {testResult.message}
            </div>
          )}

          <div className="flex items-center gap-3 pt-1">
            <button
              type="button"
              disabled={testing}
              onClick={handleTestNewConnection}
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-zinc-100 disabled:opacity-50"
            >
              {testing ? "Testing..." : "Test Connection & Fetch Models"}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-zinc-950 disabled:opacity-50"
            >
              {saving ? "Encrypting & Saving..." : "Save Provider"}
            </button>
          </div>
        </form>
      </div>

      {/* Semantic Analysis Preferences */}
      {prefs && (
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2 text-white">
            <Sparkles className="w-4 h-4 text-cyan-400" /> Semantic Analysis &amp; Privacy Controls
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="flex items-center justify-between rounded-xl border border-zinc-800 bg-zinc-950/70 p-3.5 cursor-pointer">
              <div>
                <div className="text-sm font-medium flex items-center gap-1.5 text-white"><Lock className="w-3.5 h-3.5 text-cyan-400" /> Enable External AI Analysis</div>
                <div className="text-xs text-zinc-400">Opt-in to send email text to your selected AI provider.</div>
              </div>
              <input
                type="checkbox"
                checked={prefs.external_ai_enabled}
                onChange={(e) => handleSavePreferences({ external_ai_enabled: e.target.checked })}
                className="h-4 w-4 accent-cyan-500"
              />
            </label>

            <label className="flex items-center justify-between rounded-xl border border-zinc-800 bg-zinc-950/70 p-3.5 cursor-pointer">
              <div>
                <div className="text-sm font-medium flex items-center gap-1.5 text-white"><EyeOff className="w-3.5 h-3.5 text-cyan-400" /> Redact PII Before Sending</div>
                <div className="text-xs text-zinc-400">Masks email addresses, phone numbers, and API tokens.</div>
              </div>
              <input
                type="checkbox"
                checked={prefs.redact_pii}
                onChange={(e) => handleSavePreferences({ redact_pii: e.target.checked })}
                className="h-4 w-4 accent-cyan-500"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Routing Mode</label>
              <select
                value={prefs.mode}
                onChange={(e) => handleSavePreferences({ mode: e.target.value as "manual" | "automatic" })}
                style={FIELD_STYLE}
                className={FIELD_CLASS}
              >
                <option value="manual" style={{ backgroundColor: "#18181b", color: "#ffffff" }}>Manual (Recommended)</option>
                <option value="automatic" style={{ backgroundColor: "#18181b", color: "#ffffff" }}>Automatic Fallback (Opt-In)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Primary Saved Credential</label>
              <select
                value={prefs.primary_credential_id || ""}
                onChange={(e) => handleSavePreferences({ primary_credential_id: e.target.value || "" })}
                style={FIELD_STYLE}
                className={FIELD_CLASS}
              >
                <option value="" style={{ backgroundColor: "#18181b", color: "#a1a1aa" }}>None selected</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id} style={{ backgroundColor: "#18181b", color: "#ffffff" }}>
                    {c.label} ({c.provider})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Primary Model Override</label>
              <input
                type="text"
                value={prefs.primary_model || ""}
                onChange={(e) => setPrefs({ ...prefs, primary_model: e.target.value })}
                onBlur={(e) => handleSavePreferences({ primary_model: e.target.value })}
                placeholder="Uses credential selected model"
                style={FIELD_STYLE}
                className={FIELD_CLASS}
              />
            </div>
          </div>
        </div>
      )}

      {/* Usage Attribution */}
      {usage && (
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold text-white">Recent AI Attribution &amp; Usage</h2>
            <div className="text-xs text-zinc-400">
              {usage.total_requests} calls · {usage.total_tokens.toLocaleString()} total tokens
            </div>
          </div>
          {usage.recent_logs.length === 0 ? (
            <p className="text-xs text-zinc-500">No BYOK semantic analysis calls recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-zinc-400 border-b border-zinc-800">
                  <tr>
                    <th className="py-2 pr-3">Provider</th>
                    <th className="py-2 pr-3">Model</th>
                    <th className="py-2 pr-3">Outcome</th>
                    <th className="py-2 pr-3">Latency</th>
                    <th className="py-2 pr-3">Tokens</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60">
                  {usage.recent_logs.slice(0, 10).map((log) => (
                    <tr key={log.id}>
                      <td className="py-2 pr-3 font-medium text-white">{log.provider}</td>
                      <td className="py-2 pr-3 font-mono text-zinc-300">{log.model}</td>
                      <td className="py-2 pr-3">{log.outcome}</td>
                      <td className="py-2 pr-3">{Math.round(log.latency_ms)} ms</td>
                      <td className="py-2 pr-3">{log.total_tokens}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
