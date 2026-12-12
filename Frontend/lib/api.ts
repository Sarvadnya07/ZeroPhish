import type { GatewayScanResponse } from "./live-tier1";

// Centralised API client for all ZeroPhish backend endpoints
const BASE = process.env.NEXT_PUBLIC_GATEWAY_URL ?? "http://localhost:8001";
const DEFAULT_TIMEOUT_MS = 15_000;

/**
 * Error thrown for any non-2xx or unparseable backend response. `message` stays
 * human-readable (existing callers display it), while `status` lets callers
 * distinguish auth failures (401/403) from validation (4xx) and server errors.
 */
export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
  get isAuthError(): boolean {
    return this.status === 401 || this.status === 403;
  }
}

function extractErrorMessage(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const msg = (detail as { message?: unknown }).message;
    if (typeof msg === "string" && msg) return msg;
  }
  // FastAPI/Pydantic 422 responses use a list of { msg } objects.
  if (Array.isArray(detail)) {
    const first = detail.find((d) => typeof (d as { msg?: unknown })?.msg === "string") as { msg: string } | undefined;
    if (first) return first.msg;
  }
  return `HTTP ${status}`;
}

interface ApiRequestInit extends RequestInit {
  timeoutMs?: number;
}

async function request<T>(
  path: string,
  options: ApiRequestInit = {},
  token?: string,
): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: callerSignal, ...fetchOptions } = options;
  const headers: Record<string, string> = {
    ...(fetchOptions.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
    ...(fetchOptions.headers as Record<string, string>),
  };
  // Chrome extension passes token via Authorization header; Web dashboard uses httpOnly cookie.
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Request timed out")), timeoutMs);
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener("abort", () => controller.abort(callerSignal.reason), { once: true });
    }
  }

  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...fetchOptions,
      headers,
      credentials: "include",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new ApiError(res.status, extractErrorMessage(err, res.status));
  }
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "The server returned an unreadable response");
  }
}


// ── Auth & Users ─────────────────────────────────────────────────────────────
export const api = {
  auth: {
    me: (token: string) => request<any>("/auth/me", {}, token),
    updateMe: (data: { full_name: string }, token: string) =>
      request<any>("/auth/me", { method: "PATCH", body: JSON.stringify(data) }, token),
  },

  // ── Gateway scan ──────────────────────────────────────────────────────────
  scan: {
    submit: (payload: any, token?: string): Promise<GatewayScanResponse> =>
      request<GatewayScanResponse>("/gateway/scan", { method: "POST", body: JSON.stringify(payload) }, token),
    status: (id: string, token?: string): Promise<GatewayScanResponse> =>
      request<GatewayScanResponse>(`/gateway/status/${id}`, {}, token),
    result: (id: string, token?: string): Promise<GatewayScanResponse> =>
      request<GatewayScanResponse>(`/gateway/result/${id}`, {}, token),
    health: (): Promise<{ status: string; timestamp?: string }> =>
      request<{ status: string; timestamp?: string }>("/gateway/health"),
  },

  // ── Incidents ─────────────────────────────────────────────────────────────
  incidents: {
    list:   (token: string, params?: string) =>
      request<any[]>(`/incidents${params ? "?" + params : ""}`, {}, token),
    get:    (id: string, token: string) => request<any>(`/incidents/${id}`, {}, token),
    create: (data: any, token: string) =>
      request<any>("/incidents", { method: "POST", body: JSON.stringify(data) }, token),
    update: (id: string, data: any, token: string) =>
      request<any>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(data) }, token),
    comment:(id: string, body: string, token: string) =>
      request<any>(`/incidents/${id}/comments`, { method: "POST", body: JSON.stringify({ body }) }, token),
    stats:  (token: string) => request<any>("/incidents/stats", {}, token),
  },

  // ── Analytics ─────────────────────────────────────────────────────────────
  analytics: {
    dashboard:    (token: string) => request<any>("/admin/dashboard", {}, token),
    heatmap:      (token: string) => request<any[]>("/analytics/heatmap", {}, token),
    feed:         (token: string) => request<any[]>("/analytics/threat-feed", {}, token),
    modelMetrics: (token: string) => request<any>("/analytics/model-metrics", {}, token),
    fpList:       (token: string, reviewed = false) =>
      request<any[]>(`/analytics/false-positives?reviewed=${String(reviewed)}`, {}, token),
    fpReport:     (
      data: { scan_id: string; reason: string; original_score: number; original_verdict: string },
      token: string,
    ) => {
      const qs = new URLSearchParams({
        scan_id: data.scan_id,
        reason: data.reason,
        original_score: String(data.original_score),
        original_verdict: data.original_verdict,
      });
      return request<any>(`/analytics/false-positives?${qs.toString()}`, { method: "POST" }, token);
    },
    fpReview:     (fpId: string, resolution: string, token: string) => {
      const qs = new URLSearchParams({ resolution });
      return request<any>(
        `/analytics/false-positives/${encodeURIComponent(fpId)}/review?${qs.toString()}`,
        { method: "PATCH" },
        token,
      );
    },
    policies:     (token: string) => request<any[]>("/admin/policies", {}, token),
    history:      (token: string) => request<any[]>("/user/history", {}, token),
    riskScore:    (token: string) => request<any>("/user/risk-score", {}, token),
  },

  // ── Awareness ─────────────────────────────────────────────────────────────
  awareness: {
    lessons:     (token: string) => request<any[]>("/awareness/lessons", {}, token),
    lesson:      (id: string, token: string) => request<any>(`/awareness/lessons/${id}`, {}, token),
    submitQuiz:  (id: string, answers: any, token: string) =>
      request<any>(`/awareness/lessons/${id}/quiz`, { method: "POST", body: JSON.stringify(answers) }, token),
    progress:    (token: string) => request<any>("/awareness/progress", {}, token),
    leaderboard: (token: string) => request<any[]>("/awareness/leaderboard", {}, token),
    campaigns:   (token: string) => request<any[]>("/awareness/campaigns", {}, token),
  },

  // ── Webhooks ──────────────────────────────────────────────────────────────
  webhooks: {
    list:   (token: string) => request<any[]>("/webhooks", {}, token),
    create: (data: any, token: string) =>
      request<any>("/webhooks", { method: "POST", body: JSON.stringify(data) }, token),
    delete: (id: string, token: string) =>
      request<void>(`/webhooks/${id}`, { method: "DELETE" }, token),
    deliveries: (token: string) => request<any[]>("/webhooks/deliveries", {}, token),
  },

  // ── Admin ──────────────────────────────────────────────────────────────────
  admin: {
    users:       (token: string) => request<any[]>("/admin/users", {}, token),
    updateUser:  (id: string, data: any, token: string) =>
      request<any>(`/admin/users/${id}`, { method: "PATCH", body: JSON.stringify(data) }, token),
    deleteUser:  (id: string, token: string) =>
      request<void>(`/admin/users/${id}`, { method: "DELETE" }, token),
  },

  // ── Email Scanner ──────────────────────────────────────────────────────────
  email: {
    scanEml: (file: File, token: string, signal?: AbortSignal) => {
      const formData = new FormData();
      formData.append("file", file);
      return request<any>(
        "/email/scan-eml",
        { method: "POST", body: formData, timeoutMs: 30_000, signal },
        token,
      );
    },
  },

  // ── AI Providers (BYOK) ────────────────────────────────────────────────────
  ai: {
    catalog: (token: string) => request<{ providers: any[] }>("/api/v1/ai/providers/catalog", {}, token),
    listCredentials: (token: string) => request<any[]>("/api/v1/ai/credentials", {}, token),
    createCredential: (data: any, token: string) =>
      request<any>("/api/v1/ai/credentials", { method: "POST", body: JSON.stringify(data) }, token),
    updateCredential: (id: string, data: any, token: string) =>
      request<any>(`/api/v1/ai/credentials/${id}`, { method: "PATCH", body: JSON.stringify(data) }, token),
    deleteCredential: (id: string, token: string) =>
      request<void>(`/api/v1/ai/credentials/${id}`, { method: "DELETE" }, token),
    testConnection: (data: any, token: string) =>
      request<any>("/api/v1/ai/credentials/test", { method: "POST", body: JSON.stringify(data), timeoutMs: 20_000 }, token),
    getPreferences: (token: string) => request<any>("/api/v1/ai/preferences", {}, token),
    updatePreferences: (data: any, token: string) =>
      request<any>("/api/v1/ai/preferences", { method: "PUT", body: JSON.stringify(data) }, token),
    usage: (token: string) => request<any>("/api/v1/ai/usage", {}, token),
  },
};
