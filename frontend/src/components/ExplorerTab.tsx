import { useCallback, useEffect, useState } from "react";
import { Download, Search } from "lucide-react";
import { api } from "../api";
import type { AuditReport, AuditSummary } from "../types";
import { SeverityBadge, StatusBadge, VerificationBadge } from "./Badges";

interface Props {
  selectedAuditId: string | null;
  onSelectAudit: (id: string | null) => void;
}

export function ExplorerTab({ selectedAuditId, onSelectAudit }: Props) {
  const [items, setItems] = useState<AuditSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [detail, setDetail] = useState<AuditReport | null>(null);
  const [loading, setLoading] = useState(false);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listAudits({
        page,
        page_size: 12,
        search: search.trim() || undefined,
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
      });
      setItems(res.items);
      setTotal(res.total);
    } finally {
      setLoading(false);
    }
  }, [page, search, statusFilter, severityFilter]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    if (!selectedAuditId) {
      setDetail(null);
      return;
    }
    api.getAudit(selectedAuditId).then(setDetail).catch(() => setDetail(null));
  }, [selectedAuditId]);

  const highlightedTurns = new Set(
    (detail?.findings || []).map((f) => f.turn_index).filter((x): x is number => x !== null)
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Call Audit Explorer</h2>
          <p className="text-sm text-slate-500">
            Search redacted audit dossiers, policy violations, FSM transitions, and invariant proofs ({total} records)
          </p>
        </div>
      </div>

      <div className="flex flex-wrap gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search call_id, audit_id, agent_id..."
            className="w-full rounded-lg border border-slate-300 pl-9 pr-3 py-1.5 text-sm"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => {
            setPage(1);
            setStatusFilter(e.target.value);
          }}
          className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
        >
          <option value="">All Statuses</option>
          <option value="compliant">Compliant</option>
          <option value="non_compliant">Non-Compliant</option>
          <option value="needs_review">Needs Review</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => {
            setPage(1);
            setSeverityFilter(e.target.value);
          }}
          className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-5 rounded-xl border border-slate-200 bg-white shadow-sm overflow-hidden">
          <div className="divide-y divide-slate-100">
            {loading && items.length === 0 ? (
              <div className="p-6 text-sm text-slate-500">Loading audits...</div>
            ) : items.length === 0 ? (
              <div className="p-6 text-sm text-slate-500">No matching audit records found.</div>
            ) : (
              items.map((row) => (
                <button
                  key={row.audit_id}
                  onClick={() => onSelectAudit(row.audit_id)}
                  className={`w-full text-left p-4 hover:bg-slate-50 transition ${
                    selectedAuditId === row.audit_id ? "bg-indigo-50/70 border-l-4 border-indigo-600" : ""
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-800 truncate">
                      {row.call_id}
                    </span>
                    <StatusBadge status={row.compliance_status} />
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <SeverityBadge severity={row.overall_severity} />
                    <span>{row.purpose}</span>
                    <span>•</span>
                    <span className="font-mono">v{row.policy_version}</span>
                    <span>•</span>
                    <span>{row.processing_latency_ms.toFixed(2)} ms</span>
                  </div>
                  {row.violated_policy_ids.length > 0 && (
                    <div className="mt-1.5 text-xs font-mono text-rose-700">
                      {row.violated_policy_ids.join(", ")}
                    </div>
                  )}
                </button>
              ))
            )}
          </div>
          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-600">
            <span>
              Page {page} of {Math.max(1, Math.ceil(total / 12))}
            </span>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={page * 12 >= total}
                onClick={() => setPage((p) => p + 1)}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>

        <div className="xl:col-span-7 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          {!detail ? (
            <div className="py-20 text-center text-sm text-slate-500">
              Select a call from the list to inspect redacted transcript, invariant proofs, and FSM state trace.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="font-mono text-base font-bold text-slate-900">{detail.call_id}</h3>
                    <StatusBadge status={detail.compliance_status} />
                    <SeverityBadge severity={detail.overall_severity} />
                  </div>
                  <p className="mt-1 text-xs text-slate-500 font-mono">
                    audit={detail.audit_id} • policy=v{detail.policy_version} ({detail.policy_checksum.slice(0, 10)}) •{" "}
                    {detail.semantic_summary.status}
                  </p>
                </div>
                <div className="flex gap-2">
                  <a
                    href={`/api/v1/audits/${detail.audit_id}/export?format=json`}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Download className="h-3.5 w-3.5" /> JSON
                  </a>
                  <a
                    href={`/api/v1/audits/${detail.audit_id}/export?format=markdown`}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Download className="h-3.5 w-3.5" /> Markdown
                  </a>
                </div>
              </div>

              {detail.findings.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Policy & Invariant Findings ({detail.findings.length})
                  </h4>
                  {detail.findings.map((f) => (
                    <div key={f.finding_id} className="rounded-lg border border-rose-200 bg-rose-50/60 p-3 text-xs space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-rose-900">
                          {f.policy_id}: {f.policy_name}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge severity={f.severity} />
                          <VerificationBadge status={f.verification_status} />
                        </div>
                      </div>
                      <p className="text-slate-800">{f.explanation}</p>
                      <p className="font-mono text-slate-600">
                        Turn={f.turn_index ?? "N/A"} | Evidence: {f.redacted_evidence}
                      </p>
                      <p className="text-indigo-900 font-medium">Remediation: {f.recommended_action}</p>
                    </div>
                  ))}
                </div>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2">
                  Redacted Conversation Transcript
                </h4>
                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {detail.redacted_turns.map((t) => {
                    const hit = highlightedTurns.has(t.turn_index);
                    return (
                      <div
                        key={t.turn_index}
                        className={`rounded-lg border p-2.5 text-xs ${
                          hit ? "border-rose-300 bg-rose-50" : "border-slate-200 bg-slate-50"
                        }`}
                      >
                        <div className="flex items-center justify-between text-slate-500 mb-1">
                          <span className="font-semibold uppercase">
                            Turn {t.turn_index} • {t.speaker}
                          </span>
                          <span className="font-mono">{t.timestamp.slice(11, 19)}</span>
                        </div>
                        <div className="text-slate-900">{t.text}</div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2">
                    Formal Safety Invariants
                  </h4>
                  <div className="space-y-1.5 max-h-56 overflow-y-auto">
                    {detail.invariant_results.map((inv) => (
                      <div key={inv.invariant_id} className="rounded border border-slate-200 p-2 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-slate-800">{inv.invariant_id}</span>
                          <VerificationBadge status={inv.status} />
                        </div>
                        <div className="text-slate-600 mt-0.5">{inv.explanation}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2">
                    FSM State Transitions ({detail.state_transitions.length})
                  </h4>
                  <div className="space-y-1.5 max-h-56 overflow-y-auto">
                    {detail.state_transitions.map((tr) => (
                      <div key={tr.step_index} className="rounded border border-slate-200 p-2 text-xs font-mono">
                        <div className="text-indigo-700 font-semibold">
                          #{tr.step_index} (T{tr.turn_index}) {tr.trigger_event}
                        </div>
                        <div className="text-slate-600">
                          {tr.dimension}: {tr.from_state} → {tr.to_state}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
