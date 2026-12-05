import { useCallback, useEffect, useState } from "react";
import { CheckSquare, Clock } from "lucide-react";
import { api } from "../api";
import type { AuditReport, AuditSummary } from "../types";
import { SeverityBadge, StatusBadge, VerificationBadge } from "./Badges";

export function ReviewQueueTab({ onReviewed }: { onReviewed: () => void }) {
  const [items, setItems] = useState<AuditSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<AuditReport | null>(null);
  const [reviewer, setReviewer] = useState("compliance.lead@yubi.internal");
  const [decision, setDecision] = useState("confirmed_violation");
  const [reason, setReason] = useState("");
  const [adminKey, setAdminKey] = useState("dev-admin-key-change-in-production");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadQueue = useCallback(async () => {
    const res = await api.listReviewQueue(1, 30);
    setItems(res.items);
    setTotal(res.total);
    if (!selected && res.items[0]) {
      const detail = await api.getAudit(res.items[0].audit_id);
      setSelected(detail);
    }
  }, [selected]);

  useEffect(() => {
    loadQueue();
  }, [loadQueue]);

  async function selectRow(auditId: string) {
    setStatusMsg(null);
    const detail = await api.getAudit(auditId);
    setSelected(detail);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setStatusMsg(null);
    try {
      await api.submitReviewDecision(selected.audit_id, adminKey, {
        reviewer,
        decision,
        reason,
      });
      setReason("");
      setStatusMsg("Immutable human review decision appended.");
      const updated = await api.getAudit(selected.audit_id);
      setSelected(updated);
      await loadQueue();
      onReviewed();
    } catch (err) {
      setStatusMsg(`Failed: ${(err as Error).message}`);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Human Review Queue</h2>
          <p className="text-sm text-slate-500">
            Uncertain evidence, critical/high violations, and immutable human decision ledger ({total} queued)
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="text-xs font-medium text-slate-600">Admin API Key:</label>
          <input
            type="password"
            value={adminKey}
            onChange={(e) => setAdminKey(e.target.value)}
            className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-mono w-56"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-5 rounded-xl border border-slate-200 bg-white shadow-sm divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
          {items.length === 0 ? (
            <div className="p-6 text-sm text-slate-500">No calls currently queued for human review.</div>
          ) : (
            items.map((item) => (
              <button
                key={item.audit_id}
                onClick={() => selectRow(item.audit_id)}
                className={`w-full text-left p-4 hover:bg-slate-50 ${
                  selected?.audit_id === item.audit_id ? "bg-indigo-50/70 border-l-4 border-indigo-600" : ""
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-900">{item.call_id}</span>
                  <SeverityBadge severity={item.overall_severity} />
                </div>
                <div className="mt-1.5 flex items-center gap-2 text-xs text-slate-500">
                  <StatusBadge status={item.compliance_status} />
                  <span>Reviews logged: {item.review_count}</span>
                </div>
              </button>
            ))
          )}
        </div>

        <div className="xl:col-span-7 rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-5">
          {!selected ? (
            <div className="py-16 text-center text-sm text-slate-500">Select an audit item to review.</div>
          ) : (
            <>
              <div className="border-b border-slate-200 pb-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-mono text-sm font-bold text-slate-900">{selected.call_id}</h3>
                  <VerificationBadge status={selected.verification_status} />
                </div>
                {selected.review_reasons.length > 0 && (
                  <p className="mt-1.5 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded px-2.5 py-1.5">
                    Trigger(s): {selected.review_reasons.join(" | ")}
                  </p>
                )}
              </div>

              <div className="space-y-2 max-h-48 overflow-y-auto">
                {selected.findings.map((f) => (
                  <div key={f.finding_id} className="rounded border border-rose-200 bg-rose-50/50 p-2.5 text-xs">
                    <div className="font-semibold text-rose-900">
                      {f.policy_id} — {f.policy_name}
                    </div>
                    <div className="text-slate-700 mt-0.5">{f.explanation}</div>
                  </div>
                ))}
              </div>

              <form onSubmit={handleSubmit} className="rounded-lg border border-slate-200 bg-slate-50 p-4 space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700 flex items-center gap-1.5">
                  <CheckSquare className="h-3.5 w-3.5 text-indigo-600" />
                  Record Immutable Human Decision
                </h4>
                {statusMsg && <div className="text-xs text-indigo-800 font-medium">{statusMsg}</div>}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Reviewer</label>
                    <input
                      required
                      value={reviewer}
                      onChange={(e) => setReviewer(e.target.value)}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Decision</label>
                    <select
                      value={decision}
                      onChange={(e) => setDecision(e.target.value)}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="confirmed_violation">Confirmed Violation</option>
                      <option value="escalated">Escalated to Compliance</option>
                      <option value="false_positive">False Positive</option>
                      <option value="cleared">Cleared / Compliant</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-slate-600 mb-1">Audit Justification</label>
                  <textarea
                    required
                    minLength={3}
                    rows={2}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Document compliance rationale..."
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
                >
                  Append Review Decision
                </button>
              </form>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2 flex items-center gap-1">
                  <Clock className="h-3.5 w-3.5" /> Immutable Decision History ({selected.human_reviews.length})
                </h4>
                {selected.human_reviews.length === 0 ? (
                  <p className="text-xs text-slate-500">No human reviews recorded yet for this audit.</p>
                ) : (
                  <div className="space-y-2">
                    {selected.human_reviews.map((hr) => (
                      <div key={hr.review_id} className="rounded border border-slate-200 p-2.5 text-xs">
                        <div className="flex items-center justify-between font-medium text-slate-900">
                          <span>
                            {hr.reviewer} → <span className="font-mono text-indigo-700">{hr.decision}</span>
                          </span>
                          <span className="font-mono text-slate-400">{hr.created_at.slice(0, 19)}</span>
                        </div>
                        <p className="mt-1 text-slate-700">{hr.reason}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
