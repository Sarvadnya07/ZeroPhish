"use client";
import React, { useEffect, useState, useCallback } from "react";
import { useAuth } from "@/lib/auth-context";
import { api } from "@/lib/api";
import { Webhook, Plus, Trash2, CheckCircle, XCircle, Loader2, X } from "lucide-react";

const EVENT_TYPES = [
  "scan.complete","scan.critical","scan.suspicious",
  "incident.created","incident.updated","circuit.opened",
  "user.registered","false_positive.flagged",
];

export default function WebhooksPage() {
  const { token } = useAuth();
  const [subs, setSubs] = useState<any[]>([]);
  const [deliveries, setDeliveries] = useState<any[]>([]);
  const [tab, setTab] = useState<"subscriptions"|"deliveries">("subscriptions");
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({ url: "", events: [] as string[], description: "" });
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    const [s, d] = await Promise.allSettled([
      api.webhooks.list(token),
      api.webhooks.deliveries(token).catch(() => []),
    ]);
    if (s.status === "fulfilled") {
      setSubs(s.value);
    } else {
      setError((s.reason as Error)?.message || "Failed to load webhook subscriptions");
    }
    if (d.status === "fulfilled") setDeliveries(d.value as any[]);
    setLoading(false);
  }, [token]);

  useEffect(() => { load(); }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setCreating(true);
    setError(null);
    try {
      const sub = await api.webhooks.create(form, token);
      setSubs(prev => [sub, ...prev]);
      setShowCreate(false);
      setForm({ url: "", events: [], description: "" });
    } catch (err: any) {
      setError(err?.message || "Failed to create webhook subscription");
    } finally { setCreating(false); }
  };

  const handleDelete = async (id: string) => {
    if (!token) return;
    setError(null);
    try {
      await api.webhooks.delete(id, token);
      setSubs(prev => prev.filter(s => s.id !== id));
    } catch (err: any) {
      setError(err?.message || "Failed to delete webhook subscription");
    }
  };

  const toggleEvent = (ev: string) => {
    setForm(f => ({
      ...f,
      events: f.events.includes(ev) ? f.events.filter(e => e !== ev) : [...f.events, ev],
    }));
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-zp-textPrimary flex items-center gap-2">
            <Webhook className="w-5 h-5 text-zp-blue" /> Webhooks
          </h1>
          <p className="text-sm text-zp-textSecondary mt-0.5">Subscribe to ZeroPhish events for real-time alerts</p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          className="flex items-center gap-2 bg-zp-cyan text-zp-bg px-4 py-2 rounded-lg text-sm font-semibold hover:bg-zp-cyan/90 transition-colors"
        >
          <Plus className="w-4 h-4" /> New Subscription
        </button>
      </div>

      <div className="flex gap-2">
        {(["subscriptions","deliveries"] as const).map(t => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 rounded-lg text-sm font-medium border transition-colors ${tab===t?"bg-zp-cyan/15 border-zp-cyan/30 text-zp-cyan":"border-zp-outlineVariant text-zp-textSecondary hover:border-zp-outline hover:text-zp-textPrimary"}`}
          >
            {t[0].toUpperCase()+t.slice(1)}
          </button>
        ))}
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#F87171]/10 border border-[#F87171]/30 text-[#F87171] text-xs flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-[#F87171] hover:text-zp-textPrimary ml-2">Dismiss</button>
        </div>
      )}

      {loading ? (
        <div className="flex justify-center py-16"><Loader2 className="w-6 h-6 text-zp-cyan animate-spin" /></div>
      ) : tab === "subscriptions" ? (
        subs.length === 0 ? (
          <div className="text-center py-16 text-zp-textSecondary text-sm">No webhook subscriptions. Create one to start receiving events.</div>
        ) : (
          <div className="space-y-3">
            {subs.map((s: any) => (
              <div key={s.id} className="bg-zp-surface border border-zp-outlineVariant rounded-xl px-5 py-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-1">
                      {s.enabled ? <CheckCircle className="w-3.5 h-3.5 text-[#34D399] flex-shrink-0" /> : <XCircle className="w-3.5 h-3.5 text-[#F87171] flex-shrink-0" />}
                      <span className="text-sm font-medium text-zp-textPrimary font-mono truncate">{s.url}</span>
                    </div>
                    {s.description && <p className="text-xs text-zp-textSecondary mb-2">{s.description}</p>}
                    <div className="flex flex-wrap gap-1.5">
                      {s.events.map((ev: string) => (
                        <span key={ev} className="px-2 py-0.5 bg-zp-blue/10 border border-zp-blue/25 text-zp-blue text-[10px] font-mono rounded-full">{ev}</span>
                      ))}
                    </div>
                    <div className="mt-2 text-[11px] text-zp-textSecondary font-mono">Secret: {s.secret.slice(0,16)}…</div>
                  </div>
                  <button onClick={() => handleDelete(s.id)} className="text-zp-textSecondary hover:text-[#F87171] transition-colors flex-shrink-0">
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )
      ) : (
        deliveries.length === 0 ? (
          <div className="text-center py-16 text-zp-textSecondary text-sm">No deliveries yet.</div>
        ) : (
          <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl overflow-hidden">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-zp-outlineVariant">
                  {["Time","Event","Status","HTTP","Duration"].map(h => (
                    <th key={h} className="px-4 py-3 text-left text-zp-textSecondary font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-zp-outlineVariant">
                {deliveries.map((d: any) => (
                  <tr key={d.id} className="hover:bg-zp-container/50">
                    <td className="px-4 py-2.5 text-zp-textSecondary font-mono">{new Date(d.attempted_at).toLocaleTimeString()}</td>
                    <td className="px-4 py-2.5"><span className="px-1.5 py-0.5 bg-zp-blue/10 text-zp-blue font-mono rounded text-[10px]">{d.event_type}</span></td>
                    <td className="px-4 py-2.5">
                      <span className={`font-medium font-mono ${d.status==="success"?"text-[#34D399]":d.status==="failed"?"text-[#F87171]":"text-[#FBBF24]"}`}>{d.status}</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-zp-textSecondary">{d.http_status ?? "—"}</td>
                    <td className="px-4 py-2.5 font-mono text-zp-textSecondary">{d.duration_ms?.toFixed(0)}ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {showCreate && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-zp-surface border border-zp-outlineVariant rounded-xl w-full max-w-lg shadow-2xl">
            <div className="flex items-center justify-between p-5 border-b border-zp-outlineVariant">
              <h2 className="text-base font-semibold text-zp-textPrimary">New Webhook Subscription</h2>
              <button onClick={() => setShowCreate(false)} className="text-zp-textSecondary hover:text-zp-textPrimary"><X className="w-5 h-5" /></button>
            </div>
            <form onSubmit={handleCreate} className="p-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-zp-textSecondary mb-1.5">Endpoint URL *</label>
                <input
                  required type="url" value={form.url}
                  onChange={e => setForm(f => ({ ...f, url: e.target.value }))}
                  className="w-full bg-zp-container border border-zp-outline rounded-lg px-3 py-2 text-sm text-zp-textPrimary focus:outline-none focus:border-zp-cyan"
                  placeholder="https://your-server.com/webhooks/zerophish"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-zp-textSecondary mb-1.5">Description</label>
                <input
                  value={form.description}
                  onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
                  className="w-full bg-zp-container border border-zp-outline rounded-lg px-3 py-2 text-sm text-zp-textPrimary focus:outline-none focus:border-zp-cyan"
                  placeholder="Slack alerting webhook"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-zp-textSecondary mb-2">Events to subscribe *</label>
                <div className="grid grid-cols-2 gap-2">
                  {EVENT_TYPES.map(ev => (
                    <label key={ev} className={`flex items-center gap-2 px-3 py-2 rounded-lg border cursor-pointer text-xs font-mono transition-colors ${form.events.includes(ev)?"bg-zp-blue/15 border-zp-blue/40 text-zp-blue":"border-zp-outlineVariant text-zp-textSecondary hover:border-zp-outline"}`}>
                      <input type="checkbox" checked={form.events.includes(ev)} onChange={() => toggleEvent(ev)} className="hidden" />
                      <div className={`w-3.5 h-3.5 rounded flex-shrink-0 border ${form.events.includes(ev)?"bg-zp-blue border-zp-blue":"border-zp-outline"} flex items-center justify-center`}>
                        {form.events.includes(ev) && <span className="text-white text-[8px]">✓</span>}
                      </div>
                      {ev}
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex gap-3 pt-2">
                <button type="button" onClick={() => setShowCreate(false)} className="flex-1 py-2.5 rounded-lg border border-zp-outline text-zp-textSecondary text-sm">Cancel</button>
                <button type="submit" disabled={creating || form.events.length === 0} className="flex-1 py-2.5 rounded-lg text-sm font-semibold bg-zp-cyan text-zp-bg hover:bg-zp-cyan/90 disabled:opacity-50">
                  {creating ? "Creating…" : "Create Subscription"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
