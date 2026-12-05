import { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Gauge, Play } from "lucide-react";
import { api } from "../api";
import type { BenchmarkResult } from "../types";

export function BenchmarksTab() {
  const [runs, setRuns] = useState<BenchmarkResult[]>([]);
  const [size, setSize] = useState(1000);
  const [workers, setWorkers] = useState(4);
  const [running, setRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.listBenchmarks();
      setRuns(res);
    } catch (err) {
      setErrorMsg(`Failed to load benchmarks: ${(err as Error).message}`);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleRun() {
    setRunning(true);
    setErrorMsg(null);
    try {
      await api.runBenchmark(size, workers, 42);
      await load();
    } catch (err) {
      setErrorMsg(`Benchmark failed: ${(err as Error).message}`);
    } finally {
      setRunning(false);
    }
  }

  const latest = runs[0] || null;
  const chartData = [...runs]
    .reverse()
    .map((r, i) => ({
      name: `#${i + 1} (${r.dataset_size}/${r.worker_count}w)`,
      throughput: r.throughput_calls_per_sec,
      p95: r.p95_latency_ms,
      p99: r.p99_latency_ms,
    }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Empirical Benchmark Telemetry</h2>
          <p className="text-sm text-slate-500">
            Measured throughput, tail latencies, memory consumption, and ground-truth classification accuracy
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={size}
            onChange={(e) => setSize(Number(e.target.value))}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value={200}>200 calls</option>
            <option value={1000}>1,000 calls</option>
            <option value={5000}>5,000 calls</option>
            <option value={10000}>10,000 calls</option>
          </select>
          <select
            value={workers}
            onChange={(e) => setWorkers(Number(e.target.value))}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value={1}>1 worker</option>
            <option value={4}>4 workers</option>
            <option value={8}>8 workers</option>
          </select>
          <button
            disabled={running}
            onClick={handleRun}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? "Benchmarking..." : "Run Live Benchmark"}
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-800">
          {errorMsg}
        </div>
      )}

      {latest && (
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
          {[
            ["Throughput", `${latest.throughput_calls_per_sec} /s`],
            ["P50 Latency", `${latest.p50_latency_ms} ms`],
            ["P95 Latency", `${latest.p95_latency_ms} ms`],
            ["P99 Latency", `${latest.p99_latency_ms} ms`],
            ["Peak Memory", `${latest.peak_memory_mb} MB`],
            ["Error Rate", `${(latest.error_rate * 100).toFixed(2)}%`],
            ["Precision", latest.precision !== null ? latest.precision.toFixed(4) : "N/A"],
            ["Recall / F1", latest.f1_score !== null ? `${latest.recall?.toFixed(3)} / ${latest.f1_score.toFixed(3)}` : "N/A"],
          ].map(([k, v]) => (
            <div key={k} className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm">
              <div className="text-[11px] font-medium text-slate-500">{k}</div>
              <div className="mt-1 text-lg font-bold text-slate-900">{v}</div>
            </div>
          ))}
        </div>
      )}

      {chartData.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-800 mb-4 flex items-center gap-2">
            <Gauge className="h-4 w-4 text-indigo-600" />
            Throughput (calls/sec) Across Recorded Runs
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="throughput" fill="#4f46e5" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-200 bg-white shadow-sm overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-200 text-xs">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="px-4 py-2.5 text-left font-semibold">Run ID</th>
              <th className="px-4 py-2.5 text-left font-semibold">Mode</th>
              <th className="px-4 py-2.5 text-right font-semibold">Calls</th>
              <th className="px-4 py-2.5 text-right font-semibold">Workers</th>
              <th className="px-4 py-2.5 text-right font-semibold">Throughput</th>
              <th className="px-4 py-2.5 text-right font-semibold">P50 / P95 / P99</th>
              <th className="px-4 py-2.5 text-right font-semibold">Mem (MB)</th>
              <th className="px-4 py-2.5 text-right font-semibold">F1</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {runs.map((r) => (
              <tr key={r.benchmark_id} className="hover:bg-slate-50">
                <td className="px-4 py-2.5 font-mono text-slate-800">{r.benchmark_id}</td>
                <td className="px-4 py-2.5">{r.mode}</td>
                <td className="px-4 py-2.5 text-right">{r.dataset_size.toLocaleString()}</td>
                <td className="px-4 py-2.5 text-right">{r.worker_count}</td>
                <td className="px-4 py-2.5 text-right font-semibold text-indigo-700">
                  {r.throughput_calls_per_sec} /s
                </td>
                <td className="px-4 py-2.5 text-right font-mono">
                  {r.p50_latency_ms} / {r.p95_latency_ms} / {r.p99_latency_ms} ms
                </td>
                <td className="px-4 py-2.5 text-right">{r.peak_memory_mb}</td>
                <td className="px-4 py-2.5 text-right font-semibold">{r.f1_score ?? "N/A"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
