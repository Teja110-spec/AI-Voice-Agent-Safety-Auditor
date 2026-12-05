"""Bounded concurrent audit pipeline with backpressure, CPU offload, and live SSE stream."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncGenerator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any

from src.invariants.fsm import ConversationFSM

from src.analysis.deterministic import DeterministicAnalysisOutput, DeterministicAnalyzer
from src.analysis.semantic import SemanticAnalyzerProvider, build_semantic_provider
from src.config import Settings
from src.database.repository import AuditRepository
from src.ingestion.validator import ValidatedCall, validate_and_prepare_call
from src.invariants.verifier import PreventiveExecutionGate
from src.policies.registry import PolicyRegistry
from src.risk.aggregator import RiskAggregator
from src.schemas.audit import AuditReport
from src.schemas.events import (
    CallRecord,
    PreventiveGateRequest,
    PreventiveGateResponse,
    StreamEventRequest,
)
from src.schemas.policies import PolicyDocument


class QueueFullError(RuntimeError):
    """Raised when the bounded ingestion queue reaches capacity (backpressure)."""


def _run_deterministic_worker_task(call_json: str, policy_json: str) -> str:
    """Pure top-level function for ProcessPoolExecutor CPU-bound evaluation."""
    call = CallRecord.model_validate_json(call_json)
    policy_doc = PolicyDocument.model_validate_json(policy_json)
    analyzer = DeterministicAnalyzer()
    out = analyzer.analyze(call, policy_doc)
    payload = {
        "trace_transitions": [t.model_dump(mode="json") for t in out.trace.transitions],
        "final_state": out.trace.final_state.model_dump(mode="json"),
        "invariant_results": [r.model_dump(mode="json") for r in out.invariant_results],
        "findings": [f.model_dump(mode="json") for f in out.findings],
        "requires_review": out.requires_review,
        "review_reasons": out.review_reasons,
    }
    return json.dumps(payload)


@dataclass
class _QueueItem:
    validated: ValidatedCall
    policy_doc: PolicyDocument
    future: asyncio.Future[tuple[AuditReport, bool]]


class AuditPipelineService:
    """Orchestrates bounded concurrency, deterministic+semantic analysis, persistence, and live SSE."""

    def __init__(
        self,
        settings: Settings,
        repository: AuditRepository,
        policy_registry: PolicyRegistry,
        semantic_provider: SemanticAnalyzerProvider | None = None,
    ) -> None:
        self.settings = settings
        self.repository = repository
        self.policy_registry = policy_registry
        self.semantic_provider = semantic_provider or build_semantic_provider(settings)
        self.deterministic_analyzer = DeterministicAnalyzer()
        self.risk_aggregator = RiskAggregator()
        self.preventive_gate = PreventiveExecutionGate()

        self._queue: asyncio.Queue[_QueueItem | None] = asyncio.Queue(maxsize=settings.queue_max_size)
        self._workers: list[asyncio.Task[None]] = []
        self._cpu_pool: ProcessPoolExecutor | None = None
        self._running = False
        self.processing_failures = 0

        # Live streaming call state & SSE subscribers.
        self._live_calls: dict[str, CallRecord] = {}
        self._live_lock = asyncio.Lock()
        self._sse_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._cpu_pool = ProcessPoolExecutor(max_workers=self.settings.cpu_pool_workers)
        for idx in range(self.settings.worker_count):
            task = asyncio.create_task(self._worker_loop(idx), name=f"audit-worker-{idx}")
            self._workers.append(task)

    async def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        for _ in self._workers:
            await self._queue.put(None)
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
            self._workers.clear()
        if self._cpu_pool is not None:
            self._cpu_pool.shutdown(wait=True, cancel_futures=False)
            self._cpu_pool = None

    async def _worker_loop(self, worker_idx: int) -> None:
        while True:
            item = await self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                result = await self._process_validated_call(item.validated, item.policy_doc)
                if not item.future.done():
                    item.future.set_result(result)
            except Exception as exc:
                self.processing_failures += 1
                if not item.future.done():
                    item.future.set_exception(exc)
            finally:
                self._queue.task_done()

    async def audit_call(
        self,
        call: CallRecord,
        raw_byte_size: int | None = None,
        use_queue: bool = True,
    ) -> tuple[AuditReport, bool]:
        """Validate, enqueue (with backpressure), analyze, persist idempotently, and return (report, inserted)."""
        policy_doc = self.policy_registry.get(call.policy_version)
        validated = validate_and_prepare_call(
            record=call,
            settings=self.settings,
            resolved_policy_version=policy_doc.version,
            raw_byte_size=raw_byte_size,
        )

        # Fast idempotency check before consuming worker capacity.
        existing = await self.repository.get_audit_by_idempotency_key(validated.idempotency_key)
        if existing is not None:
            return existing, False

        if not use_queue or not self._running:
            return await self._process_validated_call(validated, policy_doc)

        loop = asyncio.get_running_loop()
        future: asyncio.Future[tuple[AuditReport, bool]] = loop.create_future()
        item = _QueueItem(validated=validated, policy_doc=policy_doc, future=future)
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull as exc:
            raise QueueFullError(
                f"Ingestion queue full (capacity={self.settings.queue_max_size}); apply backpressure."
            ) from exc

        return await future

    async def audit_batch(
        self,
        calls: list[CallRecord],
        persist: bool = True,
    ) -> tuple[list[AuditReport], int, int, list[dict[str, Any]]]:
        """Audit a batch of calls concurrently using bounded worker concurrency."""
        semaphore = asyncio.Semaphore(max(1, self.settings.worker_count * 2))
        reports: list[AuditReport] = []
        duplicates = 0
        errors: list[dict[str, Any]] = []

        async def _eval_one(idx: int, rec: CallRecord) -> tuple[AuditReport | None, bool, dict[str, Any] | None]:
            async with semaphore:
                try:
                    policy_doc = self.policy_registry.get(rec.policy_version)
                    validated = validate_and_prepare_call(
                        record=rec,
                        settings=self.settings,
                        resolved_policy_version=policy_doc.version,
                    )
                    report = await self._evaluate_only(validated, policy_doc)
                    return report, False, None
                except Exception as exc:
                    self.processing_failures += 1
                    return None, False, {"index": idx, "call_id": rec.call_id, "error": str(exc)}

        results = await asyncio.gather(*(_eval_one(i, c) for i, c in enumerate(calls)))
        for rep, _, err in results:
            if err:
                errors.append(err)
            elif rep is not None:
                reports.append(rep)

        inserted = len(reports)
        if persist and reports:
            inserted, duplicates = await self.repository.save_audit_reports_batch(reports)
            for rep in reports[:25]:
                await self._broadcast_event(
                    {
                        "event_type": "audit_completed",
                        "call_id": rep.call_id,
                        "audit_id": rep.audit_id,
                        "compliance_status": rep.compliance_status.value,
                        "overall_severity": rep.overall_severity.value,
                        "violated_policy_ids": rep.violated_policy_ids,
                        "final_state": rep.final_fsm_state,
                        "timestamp": rep.created_at.isoformat(),
                    }
                )
        return reports, inserted, duplicates, errors

    async def _evaluate_only(
        self,
        validated: ValidatedCall,
        policy_doc: PolicyDocument,
    ) -> AuditReport:
        t0 = time.perf_counter()
        call = validated.call

        # Offload very large transcripts (>= 150 turns) to ProcessPoolExecutor to keep event loop responsive.
        if self._cpu_pool is not None and len(call.turns) >= 150:
            det_out = await self._run_deterministic_offloaded(call, policy_doc)
        else:
            det_out = self.deterministic_analyzer.analyze(call, policy_doc)

        sem_out = await self.semantic_provider.analyze(call, policy_doc)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        return self.risk_aggregator.build_report(
            call=call,
            idempotency_key=validated.idempotency_key,
            policy_doc=policy_doc,
            deterministic=det_out,
            semantic=sem_out,
            validation_warnings=validated.warnings,
            processing_latency_ms=latency_ms,
        )

    async def _run_deterministic_offloaded(
        self, call: CallRecord, policy_doc: PolicyDocument
    ) -> DeterministicAnalysisOutput:
        loop = asyncio.get_running_loop()
        raw_json = await loop.run_in_executor(
            self._cpu_pool,
            _run_deterministic_worker_task,
            call.model_dump_json(),
            policy_doc.model_dump_json(),
        )
        # Re-hydrate clean typed objects.
        from src.invariants.fsm import FSMExecutionTrace

        from src.schemas.audit import Finding
        from src.schemas.invariants import (
            ConversationFSMState,
            InvariantCheckResult,
            StateTransition,
        )

        data = json.loads(raw_json)
        final_state = ConversationFSMState.model_validate(data["final_state"])
        transitions = [StateTransition.model_validate(x) for x in data["trace_transitions"]]
        trace = FSMExecutionTrace(
            initial_state=ConversationFSMState(),
            final_state=final_state,
            transitions=transitions,
        )
        return DeterministicAnalysisOutput(
            trace=trace,
            invariant_results=[InvariantCheckResult.model_validate(x) for x in data["invariant_results"]],
            findings=[Finding.model_validate(x) for x in data["findings"]],
            requires_review=bool(data["requires_review"]),
            review_reasons=list(data["review_reasons"]),
        )

    async def _process_validated_call(
        self,
        validated: ValidatedCall,
        policy_doc: PolicyDocument,
    ) -> tuple[AuditReport, bool]:
        report = await self._evaluate_only(validated, policy_doc)
        saved_report, inserted = await self.repository.save_audit_report(report)
        if inserted:
            await self._broadcast_event(
                {
                    "event_type": "audit_completed",
                    "call_id": saved_report.call_id,
                    "audit_id": saved_report.audit_id,
                    "compliance_status": saved_report.compliance_status.value,
                    "overall_severity": saved_report.overall_severity.value,
                    "violated_policy_ids": saved_report.violated_policy_ids,
                    "final_state": saved_report.final_fsm_state,
                    "timestamp": saved_report.created_at.isoformat(),
                }
            )
        return saved_report, inserted

    async def ingest_stream_event(self, event: StreamEventRequest) -> dict[str, Any]:
        """Ingest a live streaming conversation turn, update FSM state, emit alerts, and finalize if is_final."""
        async with self._live_lock:
            existing = self._live_calls.get(event.call_id)
            if existing is None:
                call = CallRecord(
                    call_id=event.call_id,
                    agent_id=event.agent_id,
                    policy_version=event.policy_version,
                    purpose=event.purpose,
                    channel=event.channel,
                    customer_metadata=event.customer_metadata,
                    turns=[event.turn],
                )
            else:
                # Prevent duplicate event_id in live stream.
                eid = event.turn.event_id
                if eid and any(t.event_id == eid for t in existing.turns):
                    return {
                        "status": "duplicate_skipped",
                        "call_id": event.call_id,
                        "turn_count": len(existing.turns),
                    }
                turns = list(existing.turns) + [event.turn]
                call = existing.model_copy(update={"turns": turns})

            self._live_calls[event.call_id] = call

        policy_doc = self.policy_registry.get(call.policy_version)
        det = self.deterministic_analyzer.analyze(call, policy_doc)
        live_payload: dict[str, Any] = {
            "event_type": "live_turn_processed",
            "call_id": call.call_id,
            "agent_id": call.agent_id,
            "turn_index": event.turn.turn_index,
            "speaker": event.turn.speaker.value,
            "current_state": det.trace.final_state.model_dump(mode="json"),
            "active_findings": [f.model_dump(mode="json") for f in det.findings],
            "is_final": event.is_final,
            "timestamp": event.turn.timestamp.isoformat(),
        }
        await self._broadcast_event(live_payload)

        if event.is_final:
            report, inserted = await self.audit_call(call, use_queue=False)
            async with self._live_lock:
                self._live_calls.pop(event.call_id, None)
            live_payload["audit_report_id"] = report.audit_id
            live_payload["persisted"] = inserted
            live_payload["compliance_status"] = report.compliance_status.value

        return live_payload

    async def evaluate_preventive_gate(self, req: PreventiveGateRequest) -> PreventiveGateResponse:
        """Synchronously enforce FSM prerequisites before allowing a live restricted tool call."""
        async with self._live_lock:
            call = self._live_calls.get(req.call_id)
        if call is None:
            # Fail-closed: if no live call state exists, auth & consent cannot be assumed!
            from src.schemas.invariants import ConversationFSMState

            return self.preventive_gate.authorize_tool_call(
                req.call_id, ConversationFSMState(), req.tool_call
            )
        trace = ConversationFSM().run(call)
        return self.preventive_gate.authorize_tool_call(
            req.call_id, trace.final_state, req.tool_call
        )

    async def _broadcast_event(self, payload: dict[str, Any]) -> None:
        stale: list[asyncio.Queue[dict[str, Any]]] = []
        for q in self._sse_subscribers:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                stale.append(q)
        for q in stale:
            self._sse_subscribers.discard(q)

    async def subscribe_sse(self) -> AsyncGenerator[str, None]:
        """Yield Server-Sent Events for real-time monitoring dashboard."""
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._sse_subscribers.add(q)
        try:
            yield f"event: connected\ndata: {json.dumps({'status': 'connected', 'queue_depth': self.queue_depth})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"event: {event.get('event_type', 'update')}\ndata: {json.dumps(event)}\n\n"
                except TimeoutError:
                    yield f"event: heartbeat\ndata: {json.dumps({'queue_depth': self.queue_depth})}\n\n"
        finally:
            self._sse_subscribers.discard(q)
