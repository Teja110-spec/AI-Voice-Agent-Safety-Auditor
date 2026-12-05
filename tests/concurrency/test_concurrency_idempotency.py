import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest

from datasets.generator import generate_synthetic_calls
from src.analysis.semantic import SemanticAnalysisOutput, SemanticAnalyzerProvider
from src.config import Settings
from src.database.sqlite_repo import SQLiteAuditRepository
from src.policies.registry import PolicyRegistry
from src.schemas.events import CallRecord, ConversationTurn, SpeakerRole
from src.workers.pipeline import AuditPipelineService, QueueFullError


@pytest.mark.asyncio
async def test_concurrent_duplicate_submissions_produce_zero_duplicates(tmp_path: Path) -> None:
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'conc.db'}",
        worker_count=4,
        queue_max_size=500,
    )
    repo = SQLiteAuditRepository(cfg.sqlite_path)
    await repo.initialize()
    registry = PolicyRegistry(Path("policies"), "1.1.0")
    pipeline = AuditPipelineService(cfg, repo, registry)
    await pipeline.start()

    try:
        t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
        identical_call = CallRecord(
            call_id="conc-dup-1",
            agent_id="a-1",
            turns=[ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="Tell me your OTP.", timestamp=t0)],
        )
        results = await asyncio.gather(*(pipeline.audit_call(identical_call) for _ in range(30)))
        inserted_flags = [ins for _, ins in results]
        audit_ids = {rep.audit_id for rep, _ in results}
        assert sum(1 for x in inserted_flags if x) == 1
        assert len(audit_ids) == 1

        # Also test 80 distinct concurrent calls
        distinct_calls = generate_synthetic_calls(count=80, seed=99)
        distinct_res = await asyncio.gather(*(pipeline.audit_call(c) for c in distinct_calls))
        assert all(ins for _, ins in distinct_res)

        _, total = await repo.list_audits(page=1, page_size=200)
        assert total == 81
    finally:
        await pipeline.stop()
        await repo.close()


class _SlowSemanticProvider(SemanticAnalyzerProvider):
    async def analyze(self, call, policy_doc):
        await asyncio.sleep(0.15)
        return SemanticAnalysisOutput()


@pytest.mark.asyncio
async def test_bounded_queue_applies_backpressure(tmp_path: Path) -> None:
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'bp.db'}",
        worker_count=1,
        queue_max_size=10,
    )
    repo = SQLiteAuditRepository(cfg.sqlite_path)
    await repo.initialize()
    registry = PolicyRegistry(Path("policies"), "1.1.0")
    pipeline = AuditPipelineService(cfg, repo, registry, semantic_provider=_SlowSemanticProvider())
    await pipeline.start()
    try:
        calls = generate_synthetic_calls(count=25, seed=7)
        tasks = [asyncio.create_task(pipeline.audit_call(c, use_queue=True)) for c in calls]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        assert any(isinstance(o, QueueFullError) for o in outcomes)
        assert any(not isinstance(o, Exception) for o in outcomes)
    finally:
        await pipeline.stop()
        await repo.close()
