"""SQLite WAL-mode repository implementation with serialized writes and atomic idempotency."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from src.database.repository import AuditRepository
from src.schemas.audit import (
    AuditReport,
    BenchmarkResult,
    ComplianceStatus,
    DashboardMetrics,
    Finding,
    HumanReviewDecision,
    SemanticAnalysisSummary,
)
from src.schemas.events import ConversationTurn
from src.schemas.invariants import InvariantCheckResult, StateTransition, VerificationStatus
from src.schemas.policies import PolicyDocument, Severity


class SQLiteAuditRepository(AuditRepository):
    """Thread/task-safe SQLite WAL repository designed for concurrent ingestion and zero duplicate audits."""

    def __init__(self, db_path: Path, busy_timeout_ms: int = 5000) -> None:
        self.db_path = db_path
        self.busy_timeout_ms = busy_timeout_ms
        self._conn: aiosqlite.Connection | None = None
        # Serializing writes inside the single-process async runtime eliminates SQLITE_BUSY under burst load.
        self._write_lock = asyncio.Lock()

    async def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path), timeout=self.busy_timeout_ms / 1000.0)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms};")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._conn.execute("PRAGMA temp_store=MEMORY;")

        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_reports (
                audit_id TEXT PRIMARY KEY,
                call_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                policy_version TEXT NOT NULL,
                policy_checksum TEXT NOT NULL,
                purpose TEXT NOT NULL,
                channel TEXT NOT NULL,
                compliance_status TEXT NOT NULL,
                overall_severity TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                violated_policy_ids_json TEXT NOT NULL,
                violated_invariant_ids_json TEXT NOT NULL,
                invariant_results_json TEXT NOT NULL,
                final_fsm_state_json TEXT NOT NULL,
                redacted_turns_json TEXT NOT NULL,
                semantic_summary_json TEXT NOT NULL,
                requires_human_review INTEGER NOT NULL,
                review_reasons_json TEXT NOT NULL,
                processing_latency_ms REAL NOT NULL,
                is_synthetic INTEGER NOT NULL,
                validation_warnings_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_call_id ON audit_reports(call_id);
            CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_reports(compliance_status);
            CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit_reports(overall_severity);
            CREATE INDEX IF NOT EXISTS idx_audit_review ON audit_reports(requires_human_review);
            CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_reports(created_at DESC);

            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                policy_name TEXT NOT NULL,
                invariant_id TEXT,
                severity TEXT NOT NULL,
                turn_index INTEGER,
                event_id TEXT,
                redacted_evidence TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                detection_method TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                enforcement_mode TEXT NOT NULL,
                FOREIGN KEY (audit_id) REFERENCES audit_reports(audit_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_findings_audit ON findings(audit_id);
            CREATE INDEX IF NOT EXISTS idx_findings_policy ON findings(policy_id);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

            CREATE TABLE IF NOT EXISTS state_transitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                turn_index INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                dimension TEXT NOT NULL,
                from_state TEXT NOT NULL,
                to_state TEXT NOT NULL,
                trigger_event TEXT NOT NULL,
                evidence_excerpt TEXT NOT NULL,
                FOREIGN KEY (audit_id) REFERENCES audit_reports(audit_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_transitions_audit ON state_transitions(audit_id);

            CREATE TABLE IF NOT EXISTS human_reviews (
                review_id TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (audit_id) REFERENCES audit_reports(audit_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_reviews_audit ON human_reviews(audit_id);

            CREATE TABLE IF NOT EXISTS processed_events (
                event_key TEXT PRIMARY KEY,
                call_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policy_versions (
                version TEXT PRIMARY KEY,
                checksum TEXT NOT NULL,
                description TEXT NOT NULL,
                definition_json TEXT NOT NULL,
                activated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS benchmark_runs (
                benchmark_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("SQLiteAuditRepository has not been initialized.")
        return self._conn

    async def health_check(self) -> bool:
        try:
            conn = self._require_conn()
            async with conn.execute("SELECT 1") as cur:
                row = await cur.fetchone()
                return row is not None and row[0] == 1
        except Exception:
            return False

    async def mark_event_processed(self, event_key: str, call_id: str) -> bool:
        conn = self._require_conn()
        async with self._write_lock:
            cur = await conn.execute(
                "INSERT OR IGNORE INTO processed_events (event_key, call_id, created_at) VALUES (?, ?, ?)",
                (event_key, call_id, datetime.now(UTC).isoformat()),
            )
            await conn.commit()
            return cur.rowcount == 1

    async def save_audit_report(self, report: AuditReport) -> tuple[AuditReport, bool]:
        conn = self._require_conn()
        async with self._write_lock:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                cur = await conn.execute(
                    """
                    INSERT OR IGNORE INTO audit_reports (
                        audit_id, call_id, agent_id, idempotency_key, policy_version,
                        policy_checksum, purpose, channel, compliance_status, overall_severity,
                        verification_status, violated_policy_ids_json, violated_invariant_ids_json,
                        invariant_results_json, final_fsm_state_json, redacted_turns_json,
                        semantic_summary_json, requires_human_review, review_reasons_json,
                        processing_latency_ms, is_synthetic, validation_warnings_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    self._report_to_row_tuple(report),
                )
                if cur.rowcount == 0:
                    await conn.rollback()
                    existing = await self.get_audit_by_idempotency_key(report.idempotency_key)
                    return (existing or report), False

                await self._insert_children(conn, report)
                await conn.commit()
                return report, True
            except Exception:
                await conn.rollback()
                raise

    async def save_audit_reports_batch(self, reports: list[AuditReport]) -> tuple[int, int]:
        if not reports:
            return 0, 0
        conn = self._require_conn()
        inserted = 0
        duplicates = 0
        async with self._write_lock:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                for report in reports:
                    cur = await conn.execute(
                        """
                        INSERT OR IGNORE INTO audit_reports (
                            audit_id, call_id, agent_id, idempotency_key, policy_version,
                            policy_checksum, purpose, channel, compliance_status, overall_severity,
                            verification_status, violated_policy_ids_json, violated_invariant_ids_json,
                            invariant_results_json, final_fsm_state_json, redacted_turns_json,
                            semantic_summary_json, requires_human_review, review_reasons_json,
                            processing_latency_ms, is_synthetic, validation_warnings_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        self._report_to_row_tuple(report),
                    )
                    if cur.rowcount == 0:
                        duplicates += 1
                    else:
                        inserted += 1
                        await self._insert_children(conn, report)
                await conn.commit()
                return inserted, duplicates
            except Exception:
                await conn.rollback()
                raise

    @staticmethod
    def _report_to_row_tuple(report: AuditReport) -> tuple[Any, ...]:
        return (
            report.audit_id,
            report.call_id,
            report.agent_id,
            report.idempotency_key,
            report.policy_version,
            report.policy_checksum,
            report.purpose,
            report.channel,
            report.compliance_status.value,
            report.overall_severity.value,
            report.verification_status.value,
            json.dumps(report.violated_policy_ids),
            json.dumps(report.violated_invariant_ids),
            json.dumps([ir.model_dump(mode="json") for ir in report.invariant_results]),
            json.dumps(report.final_fsm_state),
            json.dumps([rt.model_dump(mode="json") for rt in report.redacted_turns]),
            json.dumps(report.semantic_summary.model_dump(mode="json")),
            1 if report.requires_human_review else 0,
            json.dumps(report.review_reasons),
            report.processing_latency_ms,
            1 if report.is_synthetic else 0,
            json.dumps(report.validation_warnings),
            report.created_at.isoformat(),
        )

    @staticmethod
    async def _insert_children(conn: aiosqlite.Connection, report: AuditReport) -> None:
        if report.findings:
            await conn.executemany(
                """
                INSERT INTO findings (
                    finding_id, audit_id, policy_id, policy_name, invariant_id, severity,
                    turn_index, event_id, redacted_evidence, explanation, recommended_action,
                    detection_method, verification_status, enforcement_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f.finding_id,
                        report.audit_id,
                        f.policy_id,
                        f.policy_name,
                        f.invariant_id,
                        f.severity.value,
                        f.turn_index,
                        f.event_id,
                        f.redacted_evidence,
                        f.explanation,
                        f.recommended_action,
                        f.detection_method.value,
                        f.verification_status.value,
                        f.enforcement_mode,
                    )
                    for f in report.findings
                ],
            )
        if report.state_transitions:
            await conn.executemany(
                """
                INSERT INTO state_transitions (
                    audit_id, step_index, turn_index, timestamp, dimension,
                    from_state, to_state, trigger_event, evidence_excerpt
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        report.audit_id,
                        st.step_index,
                        st.turn_index,
                        st.timestamp.isoformat(),
                        st.dimension,
                        st.from_state,
                        st.to_state,
                        st.trigger_event,
                        st.evidence_excerpt,
                    )
                    for st in report.state_transitions
                ],
            )

    async def get_audit_by_idempotency_key(self, idempotency_key: str) -> AuditReport | None:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT audit_id FROM audit_reports WHERE idempotency_key = ?", (idempotency_key,)
        ) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            return await self.get_audit_report(row["audit_id"])

    async def get_audit_report(self, audit_id: str) -> AuditReport | None:
        conn = self._require_conn()
        async with conn.execute("SELECT * FROM audit_reports WHERE audit_id = ?", (audit_id,)) as cur:
            row = await cur.fetchone()
        if not row:
            return None

        async with conn.execute("SELECT * FROM findings WHERE audit_id = ?", (audit_id,)) as cur:
            finding_rows = await cur.fetchall()
        async with conn.execute(
            "SELECT * FROM state_transitions WHERE audit_id = ? ORDER BY step_index ASC", (audit_id,)
        ) as cur:
            transition_rows = await cur.fetchall()
        async with conn.execute(
            "SELECT * FROM human_reviews WHERE audit_id = ? ORDER BY created_at ASC", (audit_id,)
        ) as cur:
            review_rows = await cur.fetchall()

        findings = [
            Finding(
                finding_id=r["finding_id"],
                policy_id=r["policy_id"],
                policy_name=r["policy_name"],
                invariant_id=r["invariant_id"],
                severity=Severity(r["severity"]),
                turn_index=r["turn_index"],
                event_id=r["event_id"],
                redacted_evidence=r["redacted_evidence"],
                explanation=r["explanation"],
                recommended_action=r["recommended_action"],
                detection_method=r["detection_method"],
                verification_status=VerificationStatus(r["verification_status"]),
                enforcement_mode=r["enforcement_mode"],
            )
            for r in finding_rows
        ]
        transitions = [
            StateTransition(
                step_index=r["step_index"],
                turn_index=r["turn_index"],
                timestamp=datetime.fromisoformat(r["timestamp"]),
                dimension=r["dimension"],
                from_state=r["from_state"],
                to_state=r["to_state"],
                trigger_event=r["trigger_event"],
                evidence_excerpt=r["evidence_excerpt"],
            )
            for r in transition_rows
        ]
        reviews = [
            HumanReviewDecision(
                review_id=r["review_id"],
                audit_id=r["audit_id"],
                reviewer=r["reviewer"],
                decision=r["decision"],
                reason=r["reason"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in review_rows
        ]

        return AuditReport(
            audit_id=row["audit_id"],
            call_id=row["call_id"],
            agent_id=row["agent_id"],
            idempotency_key=row["idempotency_key"],
            policy_version=row["policy_version"],
            policy_checksum=row["policy_checksum"],
            purpose=row["purpose"],
            channel=row["channel"],
            compliance_status=ComplianceStatus(row["compliance_status"]),
            overall_severity=Severity(row["overall_severity"]),
            verification_status=VerificationStatus(row["verification_status"]),
            violated_policy_ids=json.loads(row["violated_policy_ids_json"]),
            violated_invariant_ids=json.loads(row["violated_invariant_ids_json"]),
            findings=[f for f in findings],
            invariant_results=[
                InvariantCheckResult.model_validate(item)
                for item in json.loads(row["invariant_results_json"])
            ],
            state_transitions=transitions,
            final_fsm_state=json.loads(row["final_fsm_state_json"]),
            redacted_turns=[
                ConversationTurn.model_validate(item) for item in json.loads(row["redacted_turns_json"])
            ],
            semantic_summary=SemanticAnalysisSummary.model_validate(
                json.loads(row["semantic_summary_json"])
            ),
            requires_human_review=bool(row["requires_human_review"]),
            review_reasons=json.loads(row["review_reasons_json"]),
            processing_latency_ms=row["processing_latency_ms"],
            is_synthetic=bool(row["is_synthetic"]),
            validation_warnings=json.loads(row["validation_warnings_json"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            human_reviews=reviews,
        )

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
        conn = self._require_conn()
        clauses: list[str] = []
        params: list[Any] = []

        if status:
            clauses.append("compliance_status = ?")
            params.append(status)
        if severity:
            clauses.append("overall_severity = ?")
            params.append(severity)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if requires_review is not None:
            clauses.append("requires_human_review = ?")
            params.append(1 if requires_review else 0)
        if policy_id:
            clauses.append("violated_policy_ids_json LIKE ?")
            params.append(f'%"{policy_id}"%')
        if search:
            clauses.append("(call_id LIKE ? OR audit_id LIKE ? OR agent_id LIKE ? OR purpose LIKE ?)")
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        async with conn.execute(f"SELECT COUNT(*) FROM audit_reports {where_sql}", params) as cur:
            total = (await cur.fetchone())[0]

        offset = (max(page, 1) - 1) * page_size
        query = f"""
            SELECT a.audit_id, a.call_id, a.agent_id, a.policy_version, a.purpose, a.channel,
                   a.compliance_status, a.overall_severity, a.verification_status,
                   a.violated_policy_ids_json, a.violated_invariant_ids_json,
                   a.requires_human_review, a.processing_latency_ms, a.is_synthetic, a.created_at,
                   (SELECT COUNT(*) FROM human_reviews hr WHERE hr.audit_id = a.audit_id) AS review_count
            FROM audit_reports a
            {where_sql}
            ORDER BY a.created_at DESC
            LIMIT ? OFFSET ?
        """
        async with conn.execute(query, params + [page_size, offset]) as cur:
            rows = await cur.fetchall()

        items = [
            {
                "audit_id": r["audit_id"],
                "call_id": r["call_id"],
                "agent_id": r["agent_id"],
                "policy_version": r["policy_version"],
                "purpose": r["purpose"],
                "channel": r["channel"],
                "compliance_status": r["compliance_status"],
                "overall_severity": r["overall_severity"],
                "verification_status": r["verification_status"],
                "violated_policy_ids": json.loads(r["violated_policy_ids_json"]),
                "violated_invariant_ids": json.loads(r["violated_invariant_ids_json"]),
                "requires_human_review": bool(r["requires_human_review"]),
                "review_count": r["review_count"],
                "processing_latency_ms": r["processing_latency_ms"],
                "is_synthetic": bool(r["is_synthetic"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]
        return items, total

    async def add_human_review(self, decision: HumanReviewDecision) -> HumanReviewDecision:
        conn = self._require_conn()
        async with self._write_lock:
            async with conn.execute(
                "SELECT 1 FROM audit_reports WHERE audit_id = ?", (decision.audit_id,)
            ) as cur:
                if not await cur.fetchone():
                    raise KeyError(f"Audit '{decision.audit_id}' not found.")

            await conn.execute(
                """
                INSERT INTO human_reviews (review_id, audit_id, reviewer, decision, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.review_id,
                    decision.audit_id,
                    decision.reviewer,
                    decision.decision,
                    decision.reason,
                    decision.created_at.isoformat(),
                ),
            )
            await conn.commit()
        return decision

    async def get_dashboard_metrics(
        self,
        active_policy_version: str,
        queue_depth: int = 0,
        processing_failures: int = 0,
    ) -> DashboardMetrics:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN compliance_status = 'compliant' THEN 1 ELSE 0 END), 0) AS compliant,
                COALESCE(SUM(CASE WHEN compliance_status = 'non_compliant' THEN 1 ELSE 0 END), 0) AS non_compliant,
                COALESCE(SUM(CASE WHEN requires_human_review = 1 THEN 1 ELSE 0 END), 0) AS review_needed,
                COALESCE(SUM(CASE WHEN overall_severity IN ('critical', 'high') THEN 1 ELSE 0 END), 0) AS crit_high,
                COALESCE(AVG(processing_latency_ms), 0.0) AS avg_lat
            FROM audit_reports
            """
        ) as cur:
            agg = await cur.fetchone()

        sev_dist = {s.value: 0 for s in Severity}
        async with conn.execute(
            "SELECT overall_severity, COUNT(*) AS cnt FROM audit_reports GROUP BY overall_severity"
        ) as cur:
            for r in await cur.fetchall():
                sev_dist[r["overall_severity"]] = r["cnt"]

        async with conn.execute(
            """
            SELECT policy_id, policy_name, severity, COUNT(*) AS count
            FROM findings
            GROUP BY policy_id, policy_name, severity
            ORDER BY count DESC
            LIMIT 15
            """
        ) as cur:
            policy_breakdown = [
                {
                    "policy_id": r["policy_id"],
                    "policy_name": r["policy_name"],
                    "severity": r["severity"],
                    "count": r["count"],
                }
                for r in await cur.fetchall()
            ]

        async with conn.execute(
            """
            SELECT substr(created_at, 1, 16) AS bucket,
                   COUNT(*) AS total,
                   SUM(CASE WHEN compliance_status = 'compliant' THEN 1 ELSE 0 END) AS compliant,
                   SUM(CASE WHEN compliance_status = 'non_compliant' THEN 1 ELSE 0 END) AS violations,
                   SUM(CASE WHEN compliance_status = 'needs_review' THEN 1 ELSE 0 END) AS needs_review
            FROM audit_reports
            GROUP BY bucket
            ORDER BY bucket ASC
            LIMIT 48
            """
        ) as cur:
            volume_trends = [
                {
                    "bucket": r["bucket"],
                    "total": r["total"],
                    "compliant": r["compliant"],
                    "violations": r["violations"],
                    "needs_review": r["needs_review"],
                }
                for r in await cur.fetchall()
            ]

        return DashboardMetrics(
            total_calls_audited=agg["total"],
            compliant_calls=agg["compliant"],
            confirmed_violations=agg["non_compliant"],
            calls_requiring_review=agg["review_needed"],
            critical_and_high_findings=agg["crit_high"],
            average_processing_latency_ms=round(float(agg["avg_lat"]), 3),
            severity_distribution=sev_dist,
            policy_breakdown=policy_breakdown,
            volume_trends=volume_trends,
            queue_depth=queue_depth,
            processing_failures=processing_failures,
            active_policy_version=active_policy_version,
        )

    async def save_policy_version(self, doc: PolicyDocument) -> None:
        conn = self._require_conn()
        async with self._write_lock:
            await conn.execute(
                """
                INSERT OR REPLACE INTO policy_versions (version, checksum, description, definition_json, activated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    doc.version,
                    doc.checksum or "",
                    doc.description,
                    doc.model_dump_json(),
                    datetime.now(UTC).isoformat(),
                ),
            )
            await conn.commit()

    async def save_benchmark_result(self, result: BenchmarkResult) -> None:
        conn = self._require_conn()
        async with self._write_lock:
            await conn.execute(
                """
                INSERT OR REPLACE INTO benchmark_runs (benchmark_id, created_at, payload_json)
                VALUES (?, ?, ?)
                """,
                (result.benchmark_id, result.created_at.isoformat(), result.model_dump_json()),
            )
            await conn.commit()

    async def list_benchmarks(self, limit: int = 20) -> list[BenchmarkResult]:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT payload_json FROM benchmark_runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ) as cur:
            rows = await cur.fetchall()
        return [BenchmarkResult.model_validate_json(r["payload_json"]) for r in rows]
