"""CLI entrypoint for reproducible lightweight and 100,000-call stress benchmarks."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from benchmarks.runner import run_benchmark, save_benchmark_artifacts
from src.config import get_settings


async def main() -> None:
    parser = argparse.ArgumentParser(description="Yubi Voice Safety Benchmark Runner")
    parser.add_argument("--size", type=int, default=1000, help="Number of synthetic calls to evaluate")
    parser.add_argument("--workers", type=int, default=4, help="Concurrent worker count")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--no-db", action="store_true", help="Disable SQLite persistence during run")
    parser.add_argument("--compare-single", action="store_true", help="Also run a single-worker comparison")
    parser.add_argument("--out-dir", type=Path, default=Path("benchmarks/results"), help="Artifact output dir")
    args = parser.parse_args()

    settings = get_settings()
    results = []
    if args.compare_single and args.workers > 1:
        single = await run_benchmark(
            dataset_size=min(args.size, 2000),
            seed=args.seed,
            worker_count=1,
            persist_db=not args.no_db,
            settings=settings,
        )
        results.append(single)
        print(f"Single-worker ({single.dataset_size} calls): {single.throughput_calls_per_sec} calls/s, P95={single.p95_latency_ms}ms")

    conc = await run_benchmark(
        dataset_size=args.size,
        seed=args.seed,
        worker_count=args.workers,
        persist_db=not args.no_db,
        settings=settings,
    )
    results.append(conc)
    json_path, md_path = save_benchmark_artifacts(results, args.out_dir)
    print(
        f"Benchmark ({conc.dataset_size} calls, workers={conc.worker_count}, db={conc.persistence_enabled}): "
        f"{conc.throughput_calls_per_sec} calls/s | duration={conc.duration_seconds}s | "
        f"P50={conc.p50_latency_ms}ms P95={conc.p95_latency_ms}ms P99={conc.p99_latency_ms}ms | "
        f"Mem={conc.peak_memory_mb}MB | Precision={conc.precision} Recall={conc.recall} F1={conc.f1_score}"
    )
    print(f"Saved artifacts: {json_path}, {md_path}")


if __name__ == "__main__":
    asyncio.run(main())
