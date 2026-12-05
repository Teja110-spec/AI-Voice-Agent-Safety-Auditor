import type {
  AuditReport,
  AuditSummary,
  BenchmarkResult,
  DashboardMetrics,
  HumanReviewDecision,
  PolicyDocument,
} from "./types";

const BASE = "";

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, options);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      msg = err.detail || JSON.stringify(err);
    } catch {
      msg = await res.text();
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getReady: () =>
    requestJson<{
      status: string;
      database: string;
      active_policy_version: string;
      queue_depth: number;
      semantic_ai_configured: boolean;
    }>("/ready"),

  getMetrics: () => requestJson<DashboardMetrics>("/api/v1/dashboard/metrics"),

  listAudits: (params: {
    page?: number;
    page_size?: number;
    status?: string;
    severity?: string;
    policy_id?: string;
    search?: string;
    requires_review?: boolean;
  }) => {
    const q = new URLSearchParams();
    if (params.page) q.set("page", String(params.page));
    if (params.page_size) q.set("page_size", String(params.page_size));
    if (params.status) q.set("status", params.status);
    if (params.severity) q.set("severity", params.severity);
    if (params.policy_id) q.set("policy_id", params.policy_id);
    if (params.search) q.set("search", params.search);
    if (params.requires_review !== undefined) {
      q.set("requires_review", String(params.requires_review));
    }
    return requestJson<{ items: AuditSummary[]; total: number; page: number; page_size: number }>(
      `/api/v1/audits?${q.toString()}`
    );
  },

  getAudit: (auditId: string) => requestJson<AuditReport>(`/api/v1/audits/${auditId}`),

  ingestCall: (payload: unknown) =>
    requestJson<{ inserted: boolean; duplicate: boolean; report: AuditReport }>(
      "/api/v1/calls/ingest",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  sendStreamTurn: (payload: unknown) =>
    requestJson<Record<string, unknown>>("/api/v1/calls/stream/events", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  checkToolGate: (payload: unknown) =>
    requestJson<{
      allowed: boolean;
      reason: string;
      missing_prerequisites: string[];
      current_state: Record<string, string>;
      enforcement_mode: string;
    }>("/api/v1/calls/gate/tool", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listPolicies: () =>
    requestJson<{ active_version: string; versions: PolicyDocument[] }>("/api/v1/policies"),

  validatePolicy: (content: string, format: "yaml" | "json") =>
    requestJson<{
      valid: boolean;
      version: string | null;
      policy_count: number;
      errors: string[];
      warnings: string[];
    }>("/api/v1/policies/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, format }),
    }),

  activatePolicy: (
    adminKey: string,
    payload: { content?: string; format?: "yaml" | "json"; activate_version?: string }
  ) =>
    requestJson<{ active_version: string; policy: PolicyDocument }>("/api/v1/policies/activate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": adminKey,
      },
      body: JSON.stringify(payload),
    }),

  listReviewQueue: (page = 1, page_size = 20) =>
    requestJson<{ items: AuditSummary[]; total: number; page: number; page_size: number }>(
      `/api/v1/reviews/queue?page=${page}&page_size=${page_size}`
    ),

  submitReviewDecision: (
    auditId: string,
    adminKey: string,
    body: { reviewer: string; decision: string; reason: string }
  ) =>
    requestJson<HumanReviewDecision>(`/api/v1/reviews/${auditId}/decision`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": adminKey,
      },
      body: JSON.stringify(body),
    }),

  listBenchmarks: () => requestJson<BenchmarkResult[]>("/api/v1/benchmarks"),

  runBenchmark: (dataset_size: number, worker_count: number, seed = 42) =>
    requestJson<BenchmarkResult>("/api/v1/benchmarks/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dataset_size, worker_count, seed, persist_db: true }),
    }),

  generateDemoCalls: (count = 50, seed = 42) =>
    requestJson<{ generated: number; persisted: number; duplicates_skipped: number }>(
      "/api/v1/demo/generate",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count, seed }),
      }
    ),
};
