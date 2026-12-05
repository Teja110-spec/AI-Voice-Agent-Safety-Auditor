"""Abstract repository contract for audit persistence, search, metrics, and immutable reviews."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from src.schemas.audit import (
    AuditReport,
    BenchmarkResult,
    DashboardMetrics,
    HumanReviewDecision,
)
from src.schemas.policies import PolicyDocument


class AuditRepository(ABC):
    """Repository interface decoupling core auditing from SQLite vs PostgreSQL storage."""

    @abstractmethod
    async def initialize(self) -> None:
        """Create tables, indexes, and connection pragmas."""

    @abstractmethod
    async def close(self) -> None:
        """Close underlying database connections cleanly."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Verify database availability and responsiveness."""

    @abstractmethod
    async def save_audit_report(self, report: AuditReport) -> tuple[AuditReport, bool]:
        """Persist an audit report idempotently. Returns (report, was_inserted)."""

    @abstractmethod
    async def save_audit_reports_batch(self, reports: list[AuditReport]) -> tuple[int, int]:
        """Persist a batch of audit reports atomically. Returns (inserted_count, duplicate_count)."""

    @abstractmethod
    async def get_audit_report(self, audit_id: str) -> AuditReport | None:
        """Fetch a complete audit report including findings, transitions, and human reviews."""

    @abstractmethod
    async def get_audit_by_idempotency_key(self, idempotency_key: str) -> AuditReport | None:
        """Lookup existing report by idempotency key."""

    @abstractmethod
    async def list_audits(
        self,
        page: int = 1,
        page_size: int = 20,
        status: str | None = None,
        severity: str | None = None,
        policy_id: str | None = None,
        agent_id: str | None = None,
        search: str | None = None,
        requires_review: bool | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Search and paginate audit summaries. Returns (items, total_count)."""

    @abstractmethod
    async def add_human_review(self, decision: HumanReviewDecision) -> HumanReviewDecision:
        """Append an immutable human review decision to an existing audit."""

    @abstractmethod
    async def get_dashboard_metrics(
        self,
        active_policy_version: str,
        queue_depth: int = 0,
        processing_failures: int = 0,
    ) -> DashboardMetrics:
        """Compute live metrics strictly from persisted database rows."""

    @abstractmethod
    async def save_policy_version(self, doc: PolicyDocument) -> None:
        """Persist policy version metadata for historical lineage."""

    @abstractmethod
    async def save_benchmark_result(self, result: BenchmarkResult) -> None:
        """Persist an empirical benchmark execution result."""

    @abstractmethod
    async def list_benchmarks(self, limit: int = 20) -> list[BenchmarkResult]:
        """Retrieve persisted benchmark runs ordered by newest first."""

    @abstractmethod
    async def mark_event_processed(self, event_key: str, call_id: str) -> bool:
        """Record an event_key atomically. Returns True if newly recorded, False if duplicate."""
