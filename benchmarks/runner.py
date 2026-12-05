"""Reproducible empirical benchmark runner measuring throughput, tail latency, memory, and accuracy."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import tempfile
import time
import tracemalloc
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from datasets.generator import iter_synthetic_calls
from src.analysis.deterministic import DeterministicAnalyzer
from src.analysis.semantic import OfflineNoOpSemanticProvider
from src.config import Settings
from src.database.sqlite_repo import SQLiteAuditRepository
from src.ingestion.validator import validate_and_prepare_call
from src.policies.registry import PolicyRegistry
from src.risk.aggregator import RiskAggregator
from src.schemas.audit import BenchmarkResult, ComplianceStatus


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 3)


def _collect_environment() -> dict[str, Any]:
    mem = psutil.virtual_memory()
    return {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_count_logical": os.cpu_count() or 1,
        "processor": platform.processor() or platform.machine(),
        "ram_total_gb": round(mem.total / (1024**3), 2),
    }


async def run_benchmark(
    dataset_size: int = 1000,
    seed: int = 42,
    worker_count: int = 4,
    persist_db: bool = True,
    chunk_size: int = 500,
    settings: Settings | None = None,
) -> BenchmarkResult:
    """Run an empirical benchmark on `dataset_size` synthetic calls and compute real metrics."""
    cfg = settings or Settings()
    registry = PolicyRegistry(cfg.policies_dir, cfg.active_policy_version)
    policy_doc = registry.get()

    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    repo: SQLiteAuditRepository | None = None
    if persist_db:
        tmp_dir = tempfile.TemporaryDirectory(prefix="yubi_bench_")
        repo = SQLiteAuditRepository(Path(tmp_dir.name) / "benchmark.db", busy_timeout_ms=cfg.sqlite_busy_timeout_ms)
        await repo.initialize()
        await repo.save_policy_version(policy_doc)

    latencies_ms: list[float] = []
    total_turns = 0
    error_count = 0
    duplicate_count = 0
    invariant_violation_count = 0

    # Confusion matrix against independent ground truth (never read by evaluator).
    tp = fp = tn = fn = 0

    process = psutil.Process(os.getpid())
    process.cpu_percent(interval=None)
    tracemalloc.start()
    wall_start = time.perf_counter()

    analyzer = DeterministicAnalyzer()
    aggregator = RiskAggregator()
    sem_provider = OfflineNoOpSemanticProvider()
    semaphore = asyncio.Semaphore(max(1, worker_count))

    async def _eval_call(call) -> tuple[Any, bool, float, bool]:
        async with semaphore:
            t0 = time.perf_counter()
            gt = call.ground_truth
            # Strip ground_truth before entering auditing pipeline so zero label leakage is possible.
            blind_call = call.model_copy(update={"ground_truth": None})
            validated = validate_and_prepare_call(blind_call, cfg, policy_doc.version)
            det = analyzer.analyze(validated.call, policy_doc)
            sem = await sem_provider.analyze(validated.call, policy_doc)
            lat = (time.perf_counter() - t0) * 1000.0
            rep = aggregator.build_report(
                call=validated.call,
                idempotency_key=validated.idempotency_key,
                policy_doc=policy_doc,
                deterministic=det,
                semantic=sem,
                validation_warnings=validated.warnings,
                processing_latency_ms=lat,
            )
            expected_violation = (not gt.expected_compliant) if gt else False
            predicted_violation = rep.compliance_status != ComplianceStatus.COMPLIANT
            return rep, expected_violation, lat, predicted_violation

    try:
        batch = []
        for call in iter_synthetic_calls(count=dataset_size, seed=seed):
            total_turns += len(call.turns)
            batch.append(call)
            if len(batch) >= chunk_size:
                if worker_count <= 1:
                    chunk_out = []
                    for c in batch:
                        try:
                            chunk_out.append(await _eval_call(c))
                        except Exception:
                            error_count += 1
                else:
                    raw = await asyncio.gather(*(_eval_call(c) for c in batch), return_exceptions=True)
                    chunk_out = []
                    for item in raw:
                        if isinstance(item, Exception):
                            error_count += 1
                        else:
                            chunk_out.append(item)

                reports_to_save = []
                for rep, expected_viol, lat, pred_viol in chunk_out:
                    latencies_ms.append(lat)
                    invariant_violation_count += len(rep.violated_invariant_ids)
                    if expected_viol and pred_viol:
                        tp += 1
                    elif not expected_viol and pred_viol:
                        fp += 1
                    elif not expected_viol and not pred_viol:
                        tn += 1
                    else:
                        fn += 1
                    reports_to_save.append(rep)

                if repo is not None and reports_to_save:
                    _, dups = await repo.save_audit_reports_batch(reports_to_save)
                    duplicate_count += dups
                batch.clear()

        if batch:
            raw = await asyncio.gather(*(_eval_call(c) for c in batch), return_exceptions=True)
            reports_to_save = []
            for item in raw:
                if isinstance(item, Exception):
                    error_count += 1
                else:
                    rep, expected_viol, lat, pred_viol = item
                    latencies_ms.append(lat)
                    invariant_violation_count += len(rep.violated_invariant_ids)
                    if expected_viol and pred_viol:
                        tp += 1
                    elif not expected_viol and pred_viol:
                        fp += 1
                    elif not expected_viol and not pred_viol:
                        tn += 1
                    else:
                        fn += 1
                    reports_to_save.append(rep)
            if repo is not None and reports_to_save:
                _, dups = await repo.save_audit_reports_batch(reports_to_save)
                duplicate_count += dups
    finally:
        wall_elapsed = max(1e-6, time.perf_counter() - wall_start)
        _, peak_traced_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss_mb = process.memory_info().rss / (1024 * 1024)
        cpu_pct = process.cpu_percent(interval=None)
        if repo is not None:
            await repo.close()
        if tmp_dir is not None:
            tmp_dir.cleanup()

    latencies_ms.sort()
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return BenchmarkResult(
        benchmark_id=f"bench-{uuid.uuid4().hex[:12]}",
        created_at=datetime.now(UTC),
        mode="concurrent" if worker_count > 1 else "single_worker",
        dataset_size=dataset_size,
        random_seed=seed,
        worker_count=worker_count,
        average_turns_per_call=round(total_turns / max(dataset_size, 1), 2),
        persistence_enabled=persist_db,
        semantic_ai_enabled=False,
        duration_seconds=round(wall_elapsed, 4),
        throughput_calls_per_sec=round(dataset_size / wall_elapsed, 2),
        p50_latency_ms=_percentile(latencies_ms, 50),
        p95_latency_ms=_percentile(latencies_ms, 95),
        p99_latency_ms=_percentile(latencies_ms, 99),
        peak_memory_mb=round(max(rss_mb, peak_traced_bytes / (1024 * 1024)), 2),
        cpu_percent=round(cpu_pct, 2),
        error_rate=round(error_count / max(dataset_size, 1), 6),
        duplicate_count=duplicate_count,
        invariant_violation_count=invariant_violation_count,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        environment=_collect_environment(),
    )


def save_benchmark_artifacts(results: list[BenchmarkResult], out_dir: Path) -> tuple[Path, Path]:
    """Save empirical benchmark results as JSON and Markdown files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "latest_benchmark.json"
    md_path = out_dir / "latest_benchmark.md"

    json_path.write_text(
        json.dumps([r.model_dump(mode="json") for r in results], indent=2),
        encoding="utf-8",
    )

    lines = [
        "# Empirical Benchmark Results",
        "",
        f"Generated at: `{datetime.now(UTC).isoformat()}`",
        "",
        "| Mode | Dataset | Workers | DB | Duration (s) | Throughput (calls/s) | P50 (ms) | P95 (ms) | P99 (ms) | Peak Mem (MB) | Precision | Recall | F1 |",
        "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| {r.mode} | {r.dataset_size} | {r.worker_count} | {r.persistence_enabled} | "
            f"{r.duration_seconds} | {r.throughput_calls_per_sec} | {r.p50_latency_ms} | "
            f"{r.p95_latency_ms} | {r.p99_latency_ms} | {r.peak_memory_mb} | "
            f"{r.precision} | {r.recall} | {r.f1_score} |"
        )
    if results:
        lines.extend(["", "## Environment", "```json", json.dumps(results[0].environment, indent=2), "```"])

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
