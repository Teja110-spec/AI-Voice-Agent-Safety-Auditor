import pytest

from benchmarks.runner import run_benchmark


@pytest.mark.asyncio
async def test_benchmark_1000_calls_exceeds_100k_daily_throughput_and_accuracy() -> None:
    # 100,000 calls/day = ~1.16 calls/sec. Verify we exceed this by orders of magnitude on unseen seed=777.
    res = await run_benchmark(dataset_size=1000, seed=777, worker_count=4, persist_db=True)
    assert res.error_rate == 0.0
    assert res.duplicate_count == 0
    assert res.throughput_calls_per_sec >= 50.0
    assert res.f1_score is not None and res.f1_score >= 0.98
