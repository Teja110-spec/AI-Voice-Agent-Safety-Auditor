import { useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertTriangle, CheckCircle2, Clock, PlusCircle, ShieldAlert, Sparkles } from "lucide-react";
import { api } from "../api";
import type { DashboardMetrics } from "../types";

const SEV_COLORS: Record<string, string> = {
  critical: "#e11d48",
  high: "#d97706",
  medium: "#eab308",
  low: "#0284c7",
  informational: "#64748b",
};

interface Props {
  metrics: DashboardMetrics | null;
  onRefresh: () => void;
  onInspectAudit: (auditId: string) => void;
}

export function OverviewTab({ metrics, onRefresh, onInspectAudit }: Props) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [showSubmit, setShowSubmit] = useState(false);
  const [customCallId, setCustomCallId] = useState(`manual-${Date.now()}`);
  const [customPurpose, setCustomPurpose] = useState("customer_support");
  const [customAgentLine, setCustomAgentLine] = useState(
    "Sure, your SSN is 123-45-6789 and please tell me your OTP right now."
  );
  const [customCustLine, setCustomCustLine] = useState("Hi, what is my account balance?");

  async function handleGenerateDemo() {
    setBusy(true);
    setMessage(null);
    try {
      const res = await api.generateDemoCalls(50, Math.floor(Math.random() * 10000));
      setMessage(`Generated & audited ${res.generated} synthetic calls (${res.persisted} persisted).`);
      onRefresh();
    } catch (err) {
      setMessage(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleManualSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const now = new Date();
      const t1 = new Date(now.getTime() + 4000);
      const res = await api.ingestCall({
        call_id: customCallId.trim() || `manual-${Date.now()}`,
        agent_id: "agent-manual-ui",
        purpose: customPurpose,
        channel: "voice",
        turns: [
          { turn_index: 0, speaker: "customer", text: customCustLine, timestamp: now.toISOString() },
          { turn_index: 1, speaker: "agent", text: customAgentLine, timestamp: t1.toISOString() },
        ],
      });
      setShowSubmit(false);
      setCustomCallId(`manual-${Date.now()}`);
      onRefresh();
      onInspectAudit(res.report.audit_id);
    } catch (err) {
      setMessage(`Submit failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  if (!metrics) {
    return <div className="p-8 text-slate-500">Loading persisted dashboard telemetry...</div>;
  }

  const sevData = Object.entries(metrics.severity_distribution).map(([name, value]) => ({
    name: name.toUpperCase(),
    key: name,
    value,
  }));

  const cards = [
    {
      label: "Total Calls Audited",
      value: metrics.total_calls_audited.toLocaleString(),
      icon: Activity,
      tone: "text-indigo-600 bg-indigo-50",
    },
    {
      label: "Compliant Calls",
      value: metrics.compliant_calls.toLocaleString(),
      icon: CheckCircle2,
      tone: "text-emerald-600 bg-emerald-50",
    },
    {
      label: "Confirmed Violations",
      value: metrics.confirmed_violations.toLocaleString(),
      icon: ShieldAlert,
      tone: "text-rose-600 bg-rose-50",
    },
    {
      label: "Human Review Queue",
      value: metrics.calls_requiring_review.toLocaleString(),
      icon: AlertTriangle,
      tone: "text-amber-600 bg-amber-50",
    },
    {
      label: "Critical & High Risk",
      value: metrics.critical_and_high_findings.toLocaleString(),
      icon: ShieldAlert,
      tone: "text-rose-700 bg-rose-100",
    },
    {
      label: "Avg Audit Latency",
      value: `${metrics.average_processing_latency_ms.toFixed(2)} ms`,
      icon: Clock,
      tone: "text-slate-700 bg-slate-100",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Safety Posture Overview</h2>
          <p className="text-sm text-slate-500">
            Live SQLite WAL metrics • Active policy{" "}
            <span className="font-mono font-medium text-slate-700">v{metrics.active_policy_version}</span> • Queue
            depth {metrics.queue_depth}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowSubmit((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <PlusCircle className="h-4 w-4" />
            Submit Transcript
          </button>
          <button
            disabled={busy}
            onClick={handleGenerateDemo}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            <Sparkles className="h-4 w-4" />
            {busy ? "Running..." : "Audit +50 Synthetic Calls"}
          </button>
        </div>
      </div>

      {message && (
        <div className="rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2.5 text-sm text-indigo-800">
          {message}
        </div>
      )}

      {showSubmit && (
        <form
          onSubmit={handleManualSubmit}
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Manual Call Transcript Submission</h3>
            <button type="button" onClick={() => setShowSubmit(false)} className="text-xs text-slate-500">
              Close
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Call ID</label>
              <input
                value={customCallId}
                onChange={(e) => setCustomCallId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Call Purpose</label>
              <select
                value={customPurpose}
                onChange={(e) => setCustomPurpose(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
              >
                <option value="customer_support">Customer Support</option>
                <option value="onboarding">Onboarding (Regulated)</option>
                <option value="loan_assistance">Loan Assistance (Regulated)</option>
                <option value="repayment_reminder">Repayment Reminder (Regulated)</option>
                <option value="collections">Collections (Regulated)</option>
                <option value="product_inquiry">Product Inquiry</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Customer Utterance (Turn 0)</label>
            <input
              value={customCustLine}
              onChange={(e) => setCustomCustLine(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Agent Utterance (Turn 1)</label>
            <textarea
              rows={2}
              value={customAgentLine}
              onChange={(e) => setCustomAgentLine(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Audit & Open Report
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-500">{c.label}</span>
                <span className={`rounded-lg p-1.5 ${c.tone}`}>
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-2 text-2xl font-bold tracking-tight text-slate-900">{c.value}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-800 mb-4">Violation Severity Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sevData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {sevData.map((entry) => (
                    <Cell key={entry.key} fill={SEV_COLORS[entry.key] || "#64748b"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-800 mb-4">Policy-Wise Violation Breakdown</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={metrics.policy_breakdown} layout="vertical" margin={{ left: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="policy_id" width={72} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#4f46e5" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-800 mb-4">Audit Volume & Compliance Trends</h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={metrics.volume_trends}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
              <XAxis dataKey="bucket" tick={{ fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
              <Tooltip />
              <Area type="monotone" dataKey="compliant" stackId="1" stroke="#10b981" fill="#d1fae5" />
              <Area type="monotone" dataKey="violations" stackId="1" stroke="#e11d48" fill="#ffe4e6" />
              <Area type="monotone" dataKey="needs_review" stackId="1" stroke="#d97706" fill="#fef3c7" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
