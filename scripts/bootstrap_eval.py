"""Initialize database, generate reproducible sample dataset, audit it, and persist initial benchmark."""

from __future__ import annotations

import asyncio
from pathlib import Path

from benchmarks.runner import run_benchmark, save_benchmark_artifacts
from datasets.generator import generate_synthetic_calls, write_synthetic_jsonl
from src.config import get_settings
from src.database.sqlite_repo import SQLiteAuditRepository
from src.policies.registry import PolicyRegistry
from src.workers.pipeline import AuditPipelineService


async def main() -> None:
    settings = get_settings()
    repo = SQLiteAuditRepository(settings.sqlite_path, busy_timeout_ms=settings.sqlite_busy_timeout_ms)
    await repo.initialize()

    registry = PolicyRegistry(settings.policies_dir, settings.active_policy_version)
    for doc in registry.list_versions():
        await repo.save_policy_version(doc)

    pipeline = AuditPipelineService(settings=settings, repository=repo, policy_registry=registry)
    await pipeline.start()

    try:
        sample_path = Path("datasets/generated/sample_200.jsonl")
        write_synthetic_jsonl(sample_path, count=200, seed=42)
        calls = generate_synthetic_calls(count=200, seed=42)
        reports, inserted, duplicates, errors = await pipeline.audit_batch(calls, persist=True)
        print(
            f"[bootstrap] Audited {len(calls)} synthetic calls: inserted={inserted}, "
            f"duplicates={duplicates}, errors={len(errors)}, sample_file={sample_path}"
        )

        bench_single = await run_benchmark(dataset_size=500, seed=42, worker_count=1, persist_db=True, settings=settings)
        bench_conc = await run_benchmark(dataset_size=1000, seed=42, worker_count=settings.worker_count, persist_db=True, settings=settings)
        await repo.save_benchmark_result(bench_single)
        await repo.save_benchmark_result(bench_conc)
        json_path, md_path = save_benchmark_artifacts([bench_single, bench_conc], Path("benchmarks/results"))
        print(
            f"[bootstrap] Benchmark complete: 1-worker={bench_single.throughput_calls_per_sec} calls/s, "
            f"{settings.worker_count}-worker={bench_conc.throughput_calls_per_sec} calls/s, "
            f"F1={bench_conc.f1_score}, saved to {json_path} & {md_path}"
        )
    finally:
        await pipeline.stop()
        await repo.close()


if __name__ == "__main__":
    asyncio.run(main())
