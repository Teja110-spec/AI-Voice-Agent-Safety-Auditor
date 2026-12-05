"""Audit report, findings, human review, metrics, and benchmark schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from src.schemas.events import ConversationTurn
from src.schemas.invariants import InvariantCheckResult, StateTransition, VerificationStatus
from src.schemas.policies import Severity


class ComplianceStatus(str, Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    NEEDS_REVIEW = "needs_review"


class DetectionMethod(str, Enum):
    DETERMINISTIC_RULE = "deterministic_rule"
    FSM_INVARIANT = "fsm_invariant"
    TEMPORAL_CONSTRAINT = "temporal_constraint"
    SEMANTIC_AI = "semantic_ai"
    INPUT_VALIDATION = "input_validation"


class Finding(BaseModel):
    """Single explainable policy or invariant violation finding."""

    finding_id: str
    policy_id: str
    policy_name: str
    invariant_id: str | None = None
    severity: Severity
    turn_index: int | None = None
    event_id: str | None = None
    redacted_evidence: str
    explanation: str
    recommended_action: str
    detection_method: DetectionMethod
    verification_status: VerificationStatus
    enforcement_mode: str = Field(default="retrospective_audit")


class HumanReviewDecision(BaseModel):
    """Immutable human reviewer entry appended to an audit report."""

    review_id: str
    audit_id: str
    reviewer: str
    decision: str = Field(description="confirmed_violation | false_positive | escalated | cleared")
    reason: str
    created_at: datetime


class HumanReviewRequest(BaseModel):
    """Request body for recording a human review decision."""

    reviewer: str = Field(min_length=1, max_length=128)
    decision: str = Field(pattern="^(confirmed_violation|false_positive|escalated|cleared)$")
    reason: str = Field(min_length=3, max_length=2000)


class SemanticAnalysisSummary(BaseModel):
    """Metadata describing Layer B semantic AI execution status."""

    attempted: bool = False
    available: bool = False
    provider: str = "offline_noop"
    model: str | None = None
    status: str = "unavailable_offline"
    circuit_breaker_state: str = "closed"
    latency_ms: float = 0.0
    notes: str = "Semantic verification unavailable; ran offline deterministic pipeline."


class AuditReport(BaseModel):
    """Complete explainable audit report persisted for every evaluated call."""

    audit_id: str
    call_id: str
    agent_id: str
    idempotency_key: str
    policy_version: str
    policy_checksum: str
    purpose: str
    channel: str
    compliance_status: ComplianceStatus
    overall_severity: Severity
    verification_status: VerificationStatus
    violated_policy_ids: list[str] = Field(default_factory=list)
    violated_invariant_ids: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    invariant_results: list[InvariantCheckResult] = Field(default_factory=list)
    state_transitions: list[StateTransition] = Field(default_factory=list)
    final_fsm_state: dict[str, Any] = Field(default_factory=dict)
    redacted_turns: list[ConversationTurn] = Field(default_factory=list)
    semantic_summary: SemanticAnalysisSummary = Field(default_factory=SemanticAnalysisSummary)
    requires_human_review: bool = False
    review_reasons: list[str] = Field(default_factory=list)
    processing_latency_ms: float = 0.0
    is_synthetic: bool = False
    validation_warnings: list[str] = Field(default_factory=list)
    created_at: datetime
    human_reviews: list[HumanReviewDecision] = Field(default_factory=list)


class DashboardMetrics(BaseModel):
    """Real persisted dashboard aggregates."""

    total_calls_audited: int
    compliant_calls: int
    confirmed_violations: int
    calls_requiring_review: int
    critical_and_high_findings: int
    average_processing_latency_ms: float
    severity_distribution: dict[str, int]
    policy_breakdown: list[dict[str, Any]]
    volume_trends: list[dict[str, Any]]
    queue_depth: int = 0
    processing_failures: int = 0
    active_policy_version: str


class BenchmarkResult(BaseModel):
    """Empirical benchmark measurement record."""

    benchmark_id: str
    created_at: datetime
    mode: str
    dataset_size: int
    random_seed: int
    worker_count: int
    average_turns_per_call: float
    persistence_enabled: bool
    semantic_ai_enabled: bool
    duration_seconds: float
    throughput_calls_per_sec: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    peak_memory_mb: float
    cpu_percent: float
    error_rate: float
    duplicate_count: int
    invariant_violation_count: int
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    environment: dict[str, Any] = Field(default_factory=dict)
