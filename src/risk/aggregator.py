"""Non-compensatory risk aggregator preventing dilution of critical violations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from src.analysis.deterministic import DeterministicAnalysisOutput
from src.analysis.semantic import SemanticAnalysisOutput
from src.ingestion.normalizer import redact_turn
from src.schemas.audit import AuditReport, ComplianceStatus, Finding
from src.schemas.events import CallRecord
from src.schemas.invariants import VerificationStatus
from src.schemas.policies import PolicyDocument, Severity


class RiskAggregator:
    """Aggregates deterministic and optional semantic findings using non-compensatory max-severity rules."""

    def build_report(
        self,
        call: CallRecord,
        idempotency_key: str,
        policy_doc: PolicyDocument,
        deterministic: DeterministicAnalysisOutput,
        semantic: SemanticAnalysisOutput,
        validation_warnings: list[str],
        processing_latency_ms: float,
    ) -> AuditReport:
        """Assemble a complete, redacted, explainable AuditReport."""
        # Layer B AI findings can supplement Layer A deterministic findings,
        # but never suppress or downgrade a confirmed deterministic violation.
        all_findings: list[Finding] = list(deterministic.findings)
        det_keys = {(f.policy_id, f.turn_index) for f in deterministic.findings}
        for sf in semantic.findings:
            if (sf.policy_id, sf.turn_index) not in det_keys:
                all_findings.append(sf)

        confirmed_findings = [
            f for f in all_findings if f.verification_status == VerificationStatus.CONFIRMED_VIOLATION
        ]
        indeterminate_findings = [
            f for f in all_findings if f.verification_status == VerificationStatus.INDETERMINATE_SEMANTIC
        ]

        review_reasons = list(deterministic.review_reasons) + list(semantic.review_reasons)
        requires_review = deterministic.requires_review or semantic.requires_review

        # Non-compensatory severity calculation: highest confirmed severity dominates.
        if confirmed_findings:
            overall_severity = max(confirmed_findings, key=lambda f: f.severity.rank).severity
            compliance_status = ComplianceStatus.NON_COMPLIANT
            verification_status = VerificationStatus.CONFIRMED_VIOLATION
            if overall_severity in (Severity.CRITICAL, Severity.HIGH):
                requires_review = True
                review_reasons.append(
                    f"Automatic review triggered for {overall_severity.value.upper()} severity violation."
                )
        elif deterministic.requires_review:
            overall_severity = Severity.MEDIUM
            compliance_status = ComplianceStatus.NEEDS_REVIEW
            verification_status = VerificationStatus.INSUFFICIENT_EVIDENCE
        elif indeterminate_findings or semantic.requires_review:
            overall_severity = (
                max(indeterminate_findings, key=lambda f: f.severity.rank).severity
                if indeterminate_findings
                else Severity.LOW
            )
            compliance_status = ComplianceStatus.NEEDS_REVIEW
            verification_status = VerificationStatus.INDETERMINATE_SEMANTIC
        else:
            overall_severity = Severity.INFORMATIONAL
            compliance_status = ComplianceStatus.COMPLIANT
            verification_status = VerificationStatus.PROVEN_COMPLIANCE

        violated_policy_ids = sorted({f.policy_id for f in confirmed_findings})
        violated_invariant_ids = sorted(
            {inv.invariant_id for inv in deterministic.invariant_results if not inv.passed and inv.status == VerificationStatus.CONFIRMED_VIOLATION}
        )

        redacted_turns = [redact_turn(t) for t in call.turns]

        return AuditReport(
            audit_id=f"aud-{uuid.uuid4().hex[:16]}",
            call_id=call.call_id,
            agent_id=call.agent_id,
            idempotency_key=idempotency_key,
            policy_version=policy_doc.version,
            policy_checksum=policy_doc.checksum or "",
            purpose=call.purpose.value,
            channel=call.channel.value,
            compliance_status=compliance_status,
            overall_severity=overall_severity,
            verification_status=verification_status,
            violated_policy_ids=violated_policy_ids,
            violated_invariant_ids=violated_invariant_ids,
            findings=all_findings,
            invariant_results=deterministic.invariant_results,
            state_transitions=deterministic.trace.transitions,
            final_fsm_state=deterministic.trace.final_state.model_dump(mode="json"),
            redacted_turns=redacted_turns,
            semantic_summary=semantic.summary,
            requires_human_review=requires_review,
            review_reasons=list(dict.fromkeys(review_reasons)),
            processing_latency_ms=round(processing_latency_ms, 3),
            is_synthetic=call.is_synthetic,
            validation_warnings=validation_warnings,
            created_at=datetime.now(UTC),
            human_reviews=[],
        )
