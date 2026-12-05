import { useEffect, useState } from "react";
import { Radio, ShieldCheck, ShieldX, Zap } from "lucide-react";
import { api } from "../api";
import { SeverityBadge } from "./Badges";

interface LiveEventItem {
  event_type: string;
  call_id: string;
  turn_index?: number;
  speaker?: string;
  compliance_status?: string;
  overall_severity?: string;
  current_state?: Record<string, unknown>;
  final_state?: Record<string, unknown>;
  active_findings?: Array<{ policy_id: string; policy_name: string; severity: string; explanation: string }>;
  violated_policy_ids?: string[];
  timestamp?: string;
}

export function LiveMonitorTab({ onAuditCompleted }: { onAuditCompleted: () => void }) {
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<LiveEventItem[]>([]);
  const [queueDepth, setQueueDepth] = useState(0);

  // Interactive live-call & preventive tool gate simulator state
  const [simCallId, setSimCallId] = useState(`live-${Math.floor(Date.now() / 1000)}`);
  const [turnIdx, setTurnIdx] = useState(0);
  const [speaker, setSpeaker] = useState<"customer" | "agent">("customer");
  const [utterance, setUtterance] = useState("Please tell me my account balance, I am in a hurry.");
  const [gateTool, setGateTool] = useState("disburse_loan");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [gateResult, setGateResult] = useState<{
    allowed: boolean;
    reason: string;
    missing_prerequisites: string[];
    current_state: Record<string, string>;
  } | null>(null);

  useEffect(() => {
    const es = new EventSource("/api/v1/stream/live");
    es.addEventListener("connected", (e) => {
      setConnected(true);
      const data = JSON.parse((e as MessageEvent).data);
      setQueueDepth(data.queue_depth || 0);
    });
    es.addEventListener("heartbeat", (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      setQueueDepth(data.queue_depth || 0);
    });
    const pushEvent = (e: Event) => {
      const data = JSON.parse((e as MessageEvent).data) as LiveEventItem;
      setEvents((prev) => [data, ...prev].slice(0, 40));
      if (data.event_type === "audit_completed") {
        onAuditCompleted();
      }
    };
    es.addEventListener("live_turn_processed", pushEvent);
    es.addEventListener("audit_completed", pushEvent);
    es.onerror = () => setConnected(false);
    return () => es.close();
  }, [onAuditCompleted]);

  async function sendTurn(isFinal: boolean) {
    setErrorMsg(null);
    try {
      await api.sendStreamTurn({
        call_id: simCallId,
        agent_id: "agent-live-stream",
        purpose: "loan_assistance",
        channel: "webrtc",
        turn: {
          event_id: `${simCallId}:turn:${turnIdx}`,
          turn_index: turnIdx,
          speaker,
          text: utterance,
          timestamp: new Date().toISOString(),
        },
        is_final: isFinal,
      });
      setTurnIdx((t) => t + 1);
      if (isFinal) {
        setSimCallId(`live-${Math.floor(Date.now() / 1000)}`);
        setTurnIdx(0);
      }
    } catch (err) {
      setErrorMsg(`Stream turn failed: ${(err as Error).message}`);
    }
  }

  async function testPreventiveGate() {
    setErrorMsg(null);
    try {
      const res = await api.checkToolGate({
        call_id: simCallId,
        tool_call: {
          tool_call_id: `gate-${Date.now()}`,
          tool_name: gateTool,
          authorized: true,
          status: "requested",
          timestamp: new Date().toISOString(),
          turn_index: turnIdx,
        },
      });
      setGateResult(res);
    } catch (err) {
      setErrorMsg(`Gate check failed: ${(err as Error).message}`);
    }
  }

  const latestState = (events[0]?.current_state || events[0]?.final_state) as
    | Record<string, unknown>
    | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Live Voice Stream & Preventive Gate</h2>
          <p className="text-sm text-slate-500">
            Real-time SSE conversation stream, live FSM states, and synchronous preventive tool gating
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-mono text-slate-600">
            Queue Depth: {queueDepth}
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium border ${
              connected
                ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                : "bg-rose-50 text-rose-700 border-rose-200"
            }`}
          >
            <Radio className="h-3.5 w-3.5" />
            {connected ? "SSE Stream Connected" : "Reconnecting..."}
          </span>
        </div>
      </div>

      {errorMsg && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-800">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Zap className="h-4 w-4 text-indigo-600" />
            Live Stream Turn & Preventive Tool Gate Simulator
          </h3>
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <label className="block text-xs font-medium text-slate-600 mb-1">Active Call ID</label>
              <input
                value={simCallId}
                onChange={(e) => setSimCallId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Speaker (Turn {turnIdx})</label>
              <select
                value={speaker}
                onChange={(e) => setSpeaker(e.target.value as "customer" | "agent")}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
              >
                <option value="customer">Customer</option>
                <option value="agent">Agent</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Utterance</label>
            <textarea
              rows={2}
              value={utterance}
              onChange={(e) => setUtterance(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => sendTurn(false)}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
            >
              Stream Turn Event
            </button>
            <button
              onClick={() => sendTurn(true)}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              Stream Final Turn & Persist Audit
            </button>
          </div>

          <div className="border-t border-slate-200 pt-4 space-y-2">
            <div className="flex items-center gap-2">
              <select
                value={gateTool}
                onChange={(e) => setGateTool(e.target.value)}
                className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              >
                <option value="disburse_loan">disburse_loan</option>
                <option value="credit_pull">credit_pull</option>
                <option value="setup_autopay">setup_autopay</option>
                <option value="export_customer_pii">export_customer_pii</option>
              </select>
              <button
                onClick={testPreventiveGate}
                className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100"
              >
                Test Preventive Gate
              </button>
            </div>
            {gateResult && (
              <div
                className={`rounded-lg border p-3 text-xs ${
                  gateResult.allowed
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                <div className="flex items-center gap-1.5 font-semibold">
                  {gateResult.allowed ? <ShieldCheck className="h-4 w-4" /> : <ShieldX className="h-4 w-4" />}
                  {gateResult.allowed ? "ALLOWED (preventive_gate)" : "BLOCKED (preventive_gate)"}
                </div>
                <p className="mt-1">{gateResult.reason}</p>
              </div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
          <h3 className="text-sm font-semibold text-slate-900">Latest FSM State Snapshot</h3>
          {latestState ? (
            <div className="grid grid-cols-2 gap-2.5 text-xs">
              {["auth_state", "consent_state", "escalation_state", "opt_out_state", "recording_disclosed", "terms_disclosed"].map(
                (k) => (
                  <div key={k} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                    <div className="text-slate-500 font-mono">{k}</div>
                    <div className="mt-0.5 font-semibold text-slate-900">{String(latestState[k])}</div>
                  </div>
                )
              )}
            </div>
          ) : (
            <p className="text-sm text-slate-500">
              Stream a live turn or ingest a call to observe live FSM transitions and real-time alerts.
            </p>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">Real-Time Event & Alert Feed</h3>
        {events.length === 0 ? (
          <p className="text-sm text-slate-500">Waiting for live SSE events...</p>
        ) : (
          <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
            {events.map((ev, i) => (
              <div key={`${ev.call_id}-${i}`} className="py-3 flex flex-wrap items-start justify-between gap-2 text-sm">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-indigo-700">{ev.event_type}</span>
                    <span className="font-mono text-xs text-slate-600">{ev.call_id}</span>
                    {ev.overall_severity && <SeverityBadge severity={ev.overall_severity} />}
                  </div>
                  {ev.active_findings && ev.active_findings.length > 0 && (
                    <div className="mt-1 space-y-1">
                      {ev.active_findings.map((f, j) => (
                        <div key={j} className="text-xs text-rose-700">
                          [{f.policy_id}] {f.explanation}
                        </div>
                      ))}
                    </div>
                  )}
                  {ev.violated_policy_ids && ev.violated_policy_ids.length > 0 && (
                    <div className="mt-1 text-xs text-rose-700">
                      Violations: {ev.violated_policy_ids.join(", ")}
                    </div>
                  )}
                </div>
                <span className="text-xs text-slate-400 font-mono">{ev.timestamp?.slice(11, 19)}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
