"""Documented REST and Server-Sent Events endpoints for the auditing platform."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from benchmarks.runner import run_benchmark
from datasets.generator import generate_synthetic_calls
from src.api.security import require_admin_auth
from src.config import Settings
from src.database.repository import AuditRepository
from src.ingestion.adapters import (
    AudioTranscriptSegment,
    adapt_audio_transcript,
    parse_csv_calls,
    parse_json_calls,
    parse_jsonl_calls,
)
from src.ingestion.validator import PayloadValidationError
from src.policies.loader import PolicyLoadError, validate_policy_content
from src.policies.registry import PolicyRegistry
from src.reporting.exporter import export_report_markdown
from src.schemas.audit import (
    AuditReport,
    BenchmarkResult,
    DashboardMetrics,
    HumanReviewDecision,
    HumanReviewRequest,
)
from src.schemas.events import (
    BatchIngestResponse,
    CallPurpose,
    CallRecord,
    PreventiveGateRequest,
    PreventiveGateResponse,
    StreamEventRequest,
)
from src.schemas.policies import PolicyDocument, PolicyValidationResponse
from src.workers.pipeline import AuditPipelineService, QueueFullError

router = APIRouter()


def _pipeline(request: Request) -> AuditPipelineService:
    return request.app.state.pipeline


def _repo(request: Request) -> AuditRepository:
    return request.app.state.repository


def _registry(request: Request) -> PolicyRegistry:
    return request.app.state.policy_registry


def _settings(request: Request) -> Settings:
    return request.app.state.settings


class PolicyPayloadRequest(BaseModel):
    """Payload for validating or activating external YAML/JSON policies."""

    content: str | None = None
    format: Literal["yaml", "json"] = "yaml"
    activate_version: str | None = None


class BenchmarkRunRequest(BaseModel):
    dataset_size: int = Field(default=500, ge=20, le=20000)
    worker_count: int = Field(default=4, ge=1, le=32)
    seed: int = Field(default=42)
    persist_db: bool = Field(default=True)


class DemoGenerateRequest(BaseModel):
    count: int = Field(default=50, ge=1, le=2000)
    seed: int = Field(default=42)


class ASRIngestRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    purpose: CallPurpose = CallPurpose.GENERAL
    policy_version: str | None = None
    segments: list[AudioTranscriptSegment] = Field(min_length=1)


@router.get("/health", tags=["Operations"])
async def health() -> dict[str, str]:
    """Liveness check."""
    return {"status": "ok", "service": "yubi-voice-safety-auditor"}


@router.get("/ready", tags=["Operations"])
async def ready(
    repo: AuditRepository = Depends(_repo),
    pipeline: AuditPipelineService = Depends(_pipeline),
    registry: PolicyRegistry = Depends(_registry),
) -> dict[str, Any]:
    """Readiness check verifying SQLite WAL connection and active policy bundle."""
    db_ok = await repo.health_check()
    if not db_ok:
        raise HTTPException(status_code=503, detail="Database readiness check failed.")
    return {
        "status": "ready",
        "database": "connected",
        "active_policy_version": registry.active_version,
        "queue_depth": pipeline.queue_depth,
        "semantic_ai_configured": pipeline.settings.semantic_enabled,
    }


@router.post("/api/v1/calls/ingest", response_model=dict[str, Any], tags=["Ingestion"])
async def ingest_single_call(
    request: Request,
    call: CallRecord,
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> dict[str, Any]:
    """Ingest, validate, audit, and idempotently persist a single voice call transcript."""
    raw_len = int(request.headers.get("content-length") or 0) or None
    try:
        report, inserted = await pipeline.audit_call(call, raw_byte_size=raw_len)
    except PayloadValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except PolicyLoadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except QueueFullError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    return {
        "inserted": inserted,
        "duplicate": not inserted,
        "report": report.model_dump(mode="json"),
    }


@router.post("/api/v1/calls/ingest/asr", response_model=dict[str, Any], tags=["Ingestion"])
async def ingest_asr_transcript(
    payload: ASRIngestRequest,
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> dict[str, Any]:
    """Optional adapter endpoint converting timestamped ASR segments into a canonical audited call."""
    call = adapt_audio_transcript(
        call_id=payload.call_id,
        agent_id=payload.agent_id,
        segments=payload.segments,
        purpose=payload.purpose,
        policy_version=payload.policy_version,
    )
    report, inserted = await pipeline.audit_call(call)
    return {"inserted": inserted, "duplicate": not inserted, "report": report.model_dump(mode="json")}


@router.post("/api/v1/calls/ingest/batch", response_model=BatchIngestResponse, tags=["Ingestion"])
async def ingest_batch_calls(
    calls: list[CallRecord],
    pipeline: AuditPipelineService = Depends(_pipeline),
    settings: Settings = Depends(_settings),
) -> BatchIngestResponse:
    """Ingest and audit a JSON array of voice calls concurrently."""
    if len(calls) > 10000:
        raise HTTPException(status_code=413, detail="Batch size exceeds 10,000 calls per request.")
    if not calls:
        raise HTTPException(status_code=422, detail="Batch must contain at least one call.")
    _ = settings
    reports, inserted, duplicates, errors = await pipeline.audit_batch(calls, persist=True)
    return BatchIngestResponse(
        accepted=inserted,
        duplicates_skipped=duplicates,
        rejected=len(errors),
        audit_ids=[r.audit_id for r in reports],
        errors=errors,
    )


@router.post("/api/v1/calls/ingest/upload", response_model=BatchIngestResponse, tags=["Ingestion"])
async def ingest_batch_file_upload(
    file: UploadFile = File(...),
    format: str = Form(default="auto"),
    pipeline: AuditPipelineService = Depends(_pipeline),
    settings: Settings = Depends(_settings),
) -> BatchIngestResponse:
    """Ingest JSON, JSONL, or CSV transcript batch files."""
    raw = await file.read()
    if len(raw) > settings.max_payload_bytes * 10:
        raise HTTPException(status_code=413, detail="Uploaded batch file exceeds 10MB limit.")

    fname = (file.filename or "").lower()
    fmt = format.lower()
    if fmt == "auto":
        if fname.endswith(".jsonl") or fname.endswith(".ndjson"):
            fmt = "jsonl"
        elif fname.endswith(".csv"):
            fmt = "csv"
        else:
            fmt = "json"

    try:
        if fmt == "jsonl":
            calls = parse_jsonl_calls(raw)
        elif fmt == "csv":
            calls = parse_csv_calls(raw)
        else:
            calls = parse_json_calls(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Failed to parse {fmt} file: {exc}") from exc

    reports, inserted, duplicates, errors = await pipeline.audit_batch(calls, persist=True)
    return BatchIngestResponse(
        accepted=inserted,
        duplicates_skipped=duplicates,
        rejected=len(errors),
        audit_ids=[r.audit_id for r in reports],
        errors=errors,
    )


@router.post("/api/v1/calls/stream/events", tags=["Streaming & Gate"])
async def ingest_stream_event(
    event: StreamEventRequest,
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> dict[str, Any]:
    """Ingest a live voice-call conversation turn and evaluate incremental FSM state."""
    try:
        return await pipeline.ingest_stream_event(event)
    except PolicyLoadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/v1/calls/gate/tool", response_model=PreventiveGateResponse, tags=["Streaming & Gate"])
async def preventive_tool_gate(
    req: PreventiveGateRequest,
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> PreventiveGateResponse:
    """Preventive execution gate: block restricted tool calls when FSM prerequisites are missing."""
    return await pipeline.evaluate_preventive_gate(req)


@router.get("/api/v1/stream/live", tags=["Streaming & Gate"])
async def live_stream_sse(pipeline: AuditPipelineService = Depends(_pipeline)) -> StreamingResponse:
    """Server-Sent Events stream for real-time live monitoring."""
    return StreamingResponse(
        pipeline.subscribe_sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/api/v1/audits", tags=["Audits"])
async def list_audits(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    policy_id: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    requires_review: bool | None = Query(default=None),
    repo: AuditRepository = Depends(_repo),
) -> dict[str, Any]:
    """Paginated search across persisted audit reports."""
    items, total = await repo.list_audits(
        page=page,
        page_size=page_size,
        status=status,
        severity=severity,
        policy_id=policy_id,
        agent_id=agent_id,
        search=search,
        requires_review=requires_review,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/api/v1/audits/{audit_id}", response_model=AuditReport, tags=["Audits"])
async def get_audit_detail(audit_id: str, repo: AuditRepository = Depends(_repo)) -> AuditReport:
    """Retrieve complete redacted audit report, findings, invariants, and state transitions."""
    report = await repo.get_audit_report(audit_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    return report


@router.get("/api/v1/audits/{audit_id}/export", tags=["Audits"])
async def export_audit_report(
    audit_id: str,
    format: Literal["json", "markdown"] = Query(default="markdown"),
    repo: AuditRepository = Depends(_repo),
) -> Response:
    """Export an audit report in JSON or Markdown format."""
    report = await repo.get_audit_report(audit_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    if format == "json":
        return Response(
            content=json.dumps(report.model_dump(mode="json"), indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{audit_id}.json"'},
        )
    md = export_report_markdown(report)
    return PlainTextResponse(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{audit_id}.md"'},
    )


@router.get("/api/v1/policies", tags=["Policies"])
async def list_policies(registry: PolicyRegistry = Depends(_registry)) -> dict[str, Any]:
    """List all registered policy versions and indicate the currently active version."""
    docs = registry.list_versions()
    return {
        "active_version": registry.active_version,
        "versions": [d.model_dump(mode="json") for d in docs],
    }


@router.get("/api/v1/policies/{version}", response_model=PolicyDocument, tags=["Policies"])
async def get_policy_version(version: str, registry: PolicyRegistry = Depends(_registry)) -> PolicyDocument:
    """Retrieve a specific policy version definition."""
    try:
        return registry.get(version)
    except PolicyLoadError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/policies/validate", response_model=PolicyValidationResponse, tags=["Policies"])
async def validate_policy(payload: PolicyPayloadRequest) -> PolicyValidationResponse:
    """Validate candidate external YAML/JSON policy definitions without activating them."""
    if not payload.content:
        raise HTTPException(status_code=422, detail="Policy content is required for validation.")
    return validate_policy_content(payload.content, fmt=payload.format)


@router.post("/api/v1/policies/activate", tags=["Policies"])
async def activate_policy(
    payload: PolicyPayloadRequest,
    _admin: str = Depends(require_admin_auth),
    registry: PolicyRegistry = Depends(_registry),
    repo: AuditRepository = Depends(_repo),
) -> dict[str, Any]:
    """Privileged: validate and activate a new policy definition or switch active version."""
    try:
        if payload.activate_version and not payload.content:
            doc = registry.set_active_version(payload.activate_version)
        elif payload.content:
            doc = registry.register_and_activate(payload.content, fmt=payload.format, persist=True)
        else:
            raise HTTPException(status_code=422, detail="Provide either 'content' or 'activate_version'.")
        await repo.save_policy_version(doc)
        return {"active_version": registry.active_version, "policy": doc.model_dump(mode="json")}
    except PolicyLoadError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api/v1/dashboard/metrics", response_model=DashboardMetrics, tags=["Dashboard"])
async def dashboard_metrics(
    repo: AuditRepository = Depends(_repo),
    registry: PolicyRegistry = Depends(_registry),
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> DashboardMetrics:
    """Retrieve aggregated live dashboard metrics from persisted SQLite data."""
    return await repo.get_dashboard_metrics(
        active_policy_version=registry.active_version,
        queue_depth=pipeline.queue_depth,
        processing_failures=pipeline.processing_failures,
    )


@router.get("/api/v1/reviews/queue", tags=["Human Review"])
async def human_review_queue(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    repo: AuditRepository = Depends(_repo),
) -> dict[str, Any]:
    """List calls flagged for human review (uncertain evidence or high/critical findings)."""
    items, total = await repo.list_audits(
        page=page,
        page_size=page_size,
        requires_review=True,
    )
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.post("/api/v1/reviews/{audit_id}/decision", response_model=HumanReviewDecision, tags=["Human Review"])
async def submit_human_review(
    audit_id: str,
    body: HumanReviewRequest,
    _admin: str = Depends(require_admin_auth),
    repo: AuditRepository = Depends(_repo),
) -> HumanReviewDecision:
    """Privileged: append an immutable human review decision to an audit report."""
    decision = HumanReviewDecision(
        review_id=f"rev-{uuid.uuid4().hex[:12]}",
        audit_id=audit_id,
        reviewer=body.reviewer,
        decision=body.decision,
        reason=body.reason,
        created_at=datetime.now(UTC),
    )
    try:
        return await repo.add_human_review(decision)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/api/v1/benchmarks", response_model=list[BenchmarkResult], tags=["Benchmarks"])
async def list_benchmarks(
    limit: int = Query(default=20, ge=1, le=100),
    repo: AuditRepository = Depends(_repo),
) -> list[BenchmarkResult]:
    """Retrieve persisted empirical benchmark execution history."""
    return await repo.list_benchmarks(limit=limit)


@router.post("/api/v1/benchmarks/run", response_model=BenchmarkResult, tags=["Benchmarks"])
async def trigger_benchmark(
    body: BenchmarkRunRequest,
    repo: AuditRepository = Depends(_repo),
    settings: Settings = Depends(_settings),
) -> BenchmarkResult:
    """Execute a live empirical benchmark and persist the measured results."""
    result = await run_benchmark(
        dataset_size=body.dataset_size,
        seed=body.seed,
        worker_count=body.worker_count,
        persist_db=body.persist_db,
        settings=settings,
    )
    await repo.save_benchmark_result(result)
    return result


@router.post("/api/v1/demo/generate", tags=["Demo"])
async def generate_and_audit_demo(
    body: DemoGenerateRequest,
    pipeline: AuditPipelineService = Depends(_pipeline),
) -> dict[str, Any]:
    """Generate synthetic calls with a reproducible seed and audit them through the live pipeline."""
    calls = generate_synthetic_calls(count=body.count, seed=body.seed)
    reports, inserted, duplicates, errors = await pipeline.audit_batch(calls, persist=True)
    return {
        "generated": len(calls),
        "persisted": inserted,
        "duplicates_skipped": duplicates,
        "errors": len(errors),
        "sample_audit_ids": [r.audit_id for r in reports[:10]],
    }
