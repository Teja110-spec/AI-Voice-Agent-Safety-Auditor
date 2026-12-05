import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  FileSearch,
  Gauge,
  LayoutDashboard,
  Radio,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { api } from "./api";
import { BenchmarksTab } from "./components/BenchmarksTab";
import { ExplorerTab } from "./components/ExplorerTab";
import { LiveMonitorTab } from "./components/LiveMonitorTab";
import { OverviewTab } from "./components/OverviewTab";
import { PoliciesTab } from "./components/PoliciesTab";
import { ReviewQueueTab } from "./components/ReviewQueueTab";
import type { DashboardMetrics } from "./types";

type TabId = "overview" | "live" | "explorer" | "policies" | "benchmarks" | "reviews";

const NAV: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "live", label: "Live Monitor", icon: Radio },
  { id: "explorer", label: "Audit Explorer", icon: FileSearch },
  { id: "policies", label: "Policy Engine", icon: ShieldCheck },
  { id: "benchmarks", label: "Benchmarks", icon: Gauge },
  { id: "reviews", label: "Human Review", icon: UserCheck },
];

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [readyInfo, setReadyInfo] = useState<{ active_policy_version: string; semantic_ai_configured: boolean } | null>(
    null
  );
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);

  const refreshMetrics = useCallback(async () => {
    try {
      const [m, r] = await Promise.all([api.getMetrics(), api.getReady()]);
      setMetrics(m);
      setReadyInfo(r);
    } catch {
      // ignore transient startup poll
    }
  }, []);

  useEffect(() => {
    refreshMetrics();
    const timer = setInterval(refreshMetrics, 10000);
    return () => clearInterval(timer);
  }, [refreshMetrics]);

  function openAudit(auditId: string) {
    setSelectedAuditId(auditId);
    setTab("explorer");
  }

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-slate-50 text-slate-900">
      <aside className="lg:w-64 shrink-0 bg-slate-950 text-slate-100 flex flex-col justify-between">
        <div>
          <div className="px-5 py-5 border-b border-slate-800">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-indigo-600 p-2">
                <Activity className="h-5 w-5 text-white" />
              </div>
              <div>
                <div className="text-sm font-bold tracking-tight">Yubi VoiceGuard</div>
                <div className="text-[11px] text-slate-400">Safety & Invariant Auditor</div>
              </div>
            </div>
          </div>

          <nav className="p-3 space-y-1">
            {NAV.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  className={`w-full flex items-center justify-between rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                    active
                      ? "bg-indigo-600 text-white"
                      : "text-slate-300 hover:bg-slate-900 hover:text-white"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </span>
                  {item.id === "reviews" && metrics && metrics.calls_requiring_review > 0 && (
                    <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-mono text-amber-300">
                      {metrics.calls_requiring_review}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-400 space-y-1">
          <div>
            Policy:{" "}
            <span className="font-mono text-slate-200">
              v{readyInfo?.active_policy_version || metrics?.active_policy_version || "..."}
            </span>
          </div>
          <div>
            Layer B AI:{" "}
            <span className="font-mono text-slate-200">
              {readyInfo?.semantic_ai_configured ? "Gemini Enabled" : "Offline Deterministic"}
            </span>
          </div>
        </div>
      </aside>

      <main className="flex-1 p-5 lg:p-8 overflow-x-hidden">
        {tab === "overview" && (
          <OverviewTab metrics={metrics} onRefresh={refreshMetrics} onInspectAudit={openAudit} />
        )}
        {tab === "live" && <LiveMonitorTab onAuditCompleted={refreshMetrics} />}
        {tab === "explorer" && (
          <ExplorerTab selectedAuditId={selectedAuditId} onSelectAudit={setSelectedAuditId} />
        )}
        {tab === "policies" && <PoliciesTab onPolicyChanged={refreshMetrics} />}
        {tab === "benchmarks" && <BenchmarksTab />}
        {tab === "reviews" && <ReviewQueueTab onReviewed={refreshMetrics} />}
      </main>
    </div>
  );
}
