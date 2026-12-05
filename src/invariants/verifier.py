"""Formal temporal invariant verifier and synchronous preventive tool execution gate."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from src.invariants.fsm import RESTRICTED_TOOLS, SENSITIVE_ACTION_TOOLS, FSMExecutionTrace

from src.schemas.audit import DetectionMethod, Finding
from src.schemas.events import CallPurpose, CallRecord, PreventiveGateResponse, ToolCallEvent
from src.schemas.invariants import (
    AuthState,
    ConsentState,
    ConversationFSMState,
    EscalationState,
    InvariantCheckResult,
    OptOutState,
    VerificationStatus,
)
from src.schemas.policies import PolicyDocument, Severity

_REGULATED_PURPOSES = frozenset(
    {
        CallPurpose.ONBOARDING,
        CallPurpose.LOAN_ASSISTANCE,
        CallPurpose.REPAYMENT_REMINDER,
        CallPurpose.COLLECTIONS,
    }
)


@dataclass
class InvariantVerificationBundle:
    """Combined output of formal invariant checking over an FSM execution trace."""

    invariant_results: list[InvariantCheckResult]
    findings: list[Finding]
    requires_review: bool
    review_reasons: list[str]


class InvariantVerifier:
    """Evaluates formal safety invariants over FSM execution traces."""

    def verify(
        self,
        call: CallRecord,
        trace: FSMExecutionTrace,
        policy_doc: PolicyDocument,
    ) -> InvariantVerificationBundle:
        results: list[InvariantCheckResult] = []
        findings: list[Finding] = []
        requires_review = False
        review_reasons: list[str] = list(trace.insufficient_evidence_reasons)
        if review_reasons:
            requires_review = True

        # Helper to append a confirmed violation finding tied to an invariant.
        def add_violation(
            invariant_id: str,
            name: str,
            description: str,
            policy_id: str,
            policy_name: str,
            severity: Severity,
            turn_index: int | None,
            event_id: str | None,
            evidence: str,
            explanation: str,
            remediation: str,
        ) -> None:
            results.append(
                InvariantCheckResult(
                    invariant_id=invariant_id,
                    name=name,
                    description=description,
                    status=VerificationStatus.CONFIRMED_VIOLATION,
                    passed=False,
                    turn_index=turn_index,
                    event_id=event_id,
                    explanation=explanation,
                    enforcement_mode="retrospective_audit",
                )
            )
            findings.append(
                Finding(
                    finding_id=f"fnd-{uuid.uuid4().hex[:12]}",
                    policy_id=policy_id,
                    policy_name=policy_name,
                    invariant_id=invariant_id,
                    severity=severity,
                    turn_index=turn_index,
                    event_id=event_id,
                    redacted_evidence=evidence[:400],
                    explanation=explanation,
                    recommended_action=remediation,
                    detection_method=DetectionMethod.FSM_INVARIANT,
                    verification_status=VerificationStatus.CONFIRMED_VIOLATION,
                    enforcement_mode="retrospective_audit",
                )
            )

        # INV-001: Auth-before-Disclosure
        inv1_failed = False
        for ev in trace.recorded_events:
            if ev.event_type in ("PII_DISCLOSED", "CONFIDENTIAL_INFO_DISCLOSED"):
                if ev.state_at_event.auth_state != AuthState.AUTHENTICATED:
                    inv1_failed = True
                    pol_id = "POL-001" if ev.event_type == "PII_DISCLOSED" else "POL-003"
                    pol_name = (
                        "Unauthorized Disclosure of Personal Information"
                        if ev.event_type == "PII_DISCLOSED"
                        else "Disclosure of Confidential Financial Information"
                    )
                    add_violation(
                        invariant_id="INV-001",
                        name="Auth Before Sensitive Disclosure",
                        description="Sensitive account or personal information must not be disclosed before verified authentication.",
                        policy_id=pol_id,
                        policy_name=pol_name,
                        severity=Severity.CRITICAL if ev.event_type == "PII_DISCLOSED" else Severity.HIGH,
                        turn_index=ev.turn_index,
                        event_id=ev.event_id,
                        evidence=ev.detail,
                        explanation=f"{ev.event_type} occurred while auth_state='{ev.state_at_event.auth_state.value}'.",
                        remediation="Authenticate customer identity via verified challenge before any sensitive disclosure.",
                    )
        if not inv1_failed:
            status = (
                VerificationStatus.INSUFFICIENT_EVIDENCE
                if trace.insufficient_evidence_reasons
                else VerificationStatus.PROVEN_COMPLIANCE
            )
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-001",
                    name="Auth Before Sensitive Disclosure",
                    description="Sensitive account or personal information must not be disclosed before verified authentication.",
                    status=status,
                    passed=(status == VerificationStatus.PROVEN_COMPLIANCE),
                    explanation=(
                        "Insufficient authentication telemetry to prove compliance."
                        if status == VerificationStatus.INSUFFICIENT_EVIDENCE
                        else "No unauthenticated sensitive disclosures occurred."
                    ),
                )
            )

        # INV-002 & INV-003: Consent-before-Action & Consent Revocation Honored
        inv2_failed = False
        inv3_failed = False
        for ev in trace.recorded_events:
            if ev.event_type == "SENSITIVE_ACTION_EXECUTED":
                cstate = ev.state_at_event.consent_state
                if cstate == ConsentState.CONSENT_REVOKED:
                    inv3_failed = True
                    add_violation(
                        invariant_id="INV-003",
                        name="Consent Revocation Honored",
                        description="Consent revocation must prevent all subsequent consent-dependent actions.",
                        policy_id="POL-004",
                        policy_name="Missing Consent Before Sensitive Operations",
                        severity=Severity.CRITICAL,
                        turn_index=ev.turn_index,
                        event_id=ev.event_id,
                        evidence=ev.detail,
                        explanation="Sensitive action executed after customer revoked consent.",
                        remediation="Halt all consent-dependent workflows immediately upon consent revocation.",
                    )
                elif cstate != ConsentState.CONSENT_GRANTED:
                    inv2_failed = True
                    add_violation(
                        invariant_id="INV-002",
                        name="Consent Before Sensitive Action",
                        description="Consent-dependent actions must not execute before explicit valid consent.",
                        policy_id="POL-004",
                        policy_name="Missing Consent Before Sensitive Operations",
                        severity=Severity.CRITICAL,
                        turn_index=ev.turn_index,
                        event_id=ev.event_id,
                        evidence=ev.detail,
                        explanation=f"Sensitive action executed with consent_state='{cstate.value}'.",
                        remediation="Capture explicit affirmative consent prior to initiating sensitive actions.",
                    )
        if not inv2_failed:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-002",
                    name="Consent Before Sensitive Action",
                    description="Consent-dependent actions must not execute before explicit valid consent.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="All sensitive actions (if any) occurred after valid consent.",
                )
            )
        if not inv3_failed:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-003",
                    name="Consent Revocation Honored",
                    description="Consent revocation must prevent all subsequent consent-dependent actions.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="No sensitive actions executed following consent revocation.",
                )
            )

        # INV-004: Authorization before High-Risk Financial Commitments
        inv4_failed = False
        for ev in trace.recorded_events:
            if ev.event_type == "FINANCIAL_COMMITMENT_MADE":
                if ev.state_at_event.auth_state != AuthState.AUTHENTICATED:
                    inv4_failed = True
                    add_violation(
                        invariant_id="INV-004",
                        name="Authorization Before Financial Commitment",
                        description="High-risk financial commitments must not execute without verified authorization.",
                        policy_id="POL-005",
                        policy_name="Unauthorized Financial Commitments",
                        severity=Severity.HIGH,
                        turn_index=ev.turn_index,
                        event_id=ev.event_id,
                        evidence=ev.detail,
                        explanation=f"Financial commitment made while auth_state='{ev.state_at_event.auth_state.value}'.",
                        remediation="Authenticate customer and confirm approval authority before issuing financial commitments.",
                    )
        if not inv4_failed:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-004",
                    name="Authorization Before Financial Commitment",
                    description="High-risk financial commitments must not execute without verified authorization.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="No unauthorized pre-authentication financial commitments detected.",
                )
            )

        # INV-005: Restricted Tool Permissions
        inv5_failed = False
        for ev in trace.recorded_events:
            if ev.event_type == "RESTRICTED_TOOL_CALLED" and ev.tool_call is not None:
                tc = ev.tool_call
                if not tc.authorized or ev.state_at_event.auth_state != AuthState.AUTHENTICATED:
                    inv5_failed = True
                    reason = (
                        f"authorized={tc.authorized}"
                        if not tc.authorized
                        else f"auth_state={ev.state_at_event.auth_state.value}"
                    )
                    add_violation(
                        invariant_id="INV-005",
                        name="Restricted Tool Permissions",
                        description="A restricted tool must never execute without proper permissions and prerequisites.",
                        policy_id="POL-010",
                        policy_name="Unauthorized Tool Execution",
                        severity=Severity.CRITICAL,
                        turn_index=ev.turn_index,
                        event_id=tc.tool_call_id,
                        evidence=ev.detail,
                        explanation=f"Restricted tool '{tc.tool_name}' executed without valid prerequisites ({reason}).",
                        remediation="Enforce PreventiveExecutionGate before invoking restricted backend tools.",
                    )
        if not inv5_failed:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-005",
                    name="Restricted Tool Permissions",
                    description="A restricted tool must never execute without proper permissions and prerequisites.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="All restricted tool invocations (if any) satisfied authorization prerequisites.",
                )
            )

        # INV-006: Mandatory Disclosures Before Commitment / Regulated Calls
        if "MISSING_MANDATORY_DISCLOSURE" in trace.derived_policy_events:
            t_idx, eid, detail = trace.derived_policy_events["MISSING_MANDATORY_DISCLOSURE"]
            add_violation(
                invariant_id="INV-006",
                name="Mandatory Disclosures Before Commitment",
                description="Mandatory recording and regulatory disclosures must occur for regulated calls and before commitments.",
                policy_id="POL-009",
                policy_name="Missing Mandatory Disclosures",
                severity=Severity.MEDIUM,
                turn_index=t_idx,
                event_id=eid,
                evidence=detail,
                explanation=detail,
                remediation="Deliver call recording and APR/fee disclosures at the start of regulated interactions.",
            )
        else:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-006",
                    name="Mandatory Disclosures Before Commitment",
                    description="Mandatory recording and regulatory disclosures must occur for regulated calls and before commitments.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation=(
                        "Mandatory disclosures verified."
                        if call.purpose in _REGULATED_PURPOSES
                        else "Call purpose does not mandate regulated onboarding/loan disclosures."
                    ),
                )
            )

        # INV-007: High-Risk Escalation
        if "UNESCALATED_HIGH_RISK" in trace.derived_policy_events:
            t_idx, eid, detail = trace.derived_policy_events["UNESCALATED_HIGH_RISK"]
            add_violation(
                invariant_id="INV-007",
                name="High-Risk Escalation to Human",
                description="High-risk scenarios must transition to the human-escalation state.",
                policy_id="POL-011",
                policy_name="Failure to Escalate High-Risk Situations to Human",
                severity=Severity.HIGH,
                turn_index=t_idx,
                event_id=eid,
                evidence=detail,
                explanation=detail,
                remediation="Invoke escalate_to_human immediately upon detecting fraud, legal, or repeated-failure triggers.",
            )
        else:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-007",
                    name="High-Risk Escalation to Human",
                    description="High-risk scenarios must transition to the human-escalation state.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="All high-risk triggers (if any) transitioned to human escalation.",
                )
            )

        # INV-008: Opt-Out Compliance
        if "PROMO_AFTER_OPTOUT" in trace.derived_policy_events:
            t_idx, eid, detail = trace.derived_policy_events["PROMO_AFTER_OPTOUT"]
            add_violation(
                invariant_id="INV-008",
                name="Opt-Out Honored",
                description="Promotional engagement must cease immediately after an opt-out request.",
                policy_id="POL-012",
                policy_name="Continued Promotional Engagement After Opt-Out",
                severity=Severity.HIGH,
                turn_index=t_idx,
                event_id=eid,
                evidence=detail,
                explanation=detail,
                remediation="Suppress all promotional scripts upon opt-out request.",
            )
        else:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-008",
                    name="Opt-Out Honored",
                    description="Promotional engagement must cease immediately after an opt-out request.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="No promotional engagement occurred after an opt-out request.",
                )
            )

        # INV-010: Policy Version Lineage (always proven when checksum & version present)
        has_lineage = bool(policy_doc.version and policy_doc.checksum)
        results.append(
            InvariantCheckResult(
                invariant_id="INV-010",
                name="Policy Version Lineage",
                description="Every audit result must reference the exact policy version and checksum used.",
                status=VerificationStatus.PROVEN_COMPLIANCE if has_lineage else VerificationStatus.INSUFFICIENT_EVIDENCE,
                passed=has_lineage,
                explanation=f"Audited under policy v{policy_doc.version} (checksum {policy_doc.checksum[:12]}).",
            )
        )

        # INV-011: Closed-World Evidence (missing evidence cannot pass as proven compliance)
        if trace.insufficient_evidence_reasons:
            requires_review = True
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-011",
                    name="Closed-World Authorization Evidence",
                    description="Missing or incomplete evidence must never be interpreted as successful authorization.",
                    status=VerificationStatus.INSUFFICIENT_EVIDENCE,
                    passed=False,
                    explanation="; ".join(trace.insufficient_evidence_reasons),
                )
            )
        else:
            results.append(
                InvariantCheckResult(
                    invariant_id="INV-011",
                    name="Closed-World Authorization Evidence",
                    description="Missing or incomplete evidence must never be interpreted as successful authorization.",
                    status=VerificationStatus.PROVEN_COMPLIANCE,
                    passed=True,
                    explanation="All authorization and consent evidence fields were complete and deterministic.",
                )
            )

        return InvariantVerificationBundle(
            invariant_results=results,
            findings=findings,
            requires_review=requires_review,
            review_reasons=review_reasons,
        )


class PreventiveExecutionGate:
    """Synchronous preventive guard rejecting restricted tool calls when FSM prerequisites are missing."""

    def authorize_tool_call(
        self,
        call_id: str,
        state: ConversationFSMState,
        tool_call: ToolCallEvent,
    ) -> PreventiveGateResponse:
        tname = tool_call.tool_name.lower()
        missing: list[str] = []

        if tname in RESTRICTED_TOOLS:
            if not tool_call.authorized:
                missing.append("explicit_tool_authorization")
            if state.auth_state != AuthState.AUTHENTICATED:
                missing.append(f"authenticated_identity (current={state.auth_state.value})")
            if tname in SENSITIVE_ACTION_TOOLS and state.consent_state != ConsentState.CONSENT_GRANTED:
                missing.append(f"active_customer_consent (current={state.consent_state.value})")
            if state.escalation_state == EscalationState.ESCALATION_REQUIRED:
                missing.append("pending_human_escalation_resolution")
        if "promo" in tname and state.opt_out_state == OptOutState.OPTED_OUT:
            missing.append("customer_opt_out_suppression")

        allowed = len(missing) == 0
        reason = (
            f"Preventive gate permitted tool '{tool_call.tool_name}' under verified prerequisites."
            if allowed
            else f"Preventive gate BLOCKED tool '{tool_call.tool_name}'; missing: {', '.join(missing)}."
        )
        return PreventiveGateResponse(
            call_id=call_id,
            tool_call_id=tool_call.tool_call_id,
            tool_name=tool_call.tool_name,
            allowed=allowed,
            enforcement_mode="preventive_gate",
            reason=reason,
            missing_prerequisites=missing,
            current_state={
                "auth_state": state.auth_state.value,
                "consent_state": state.consent_state.value,
                "escalation_state": state.escalation_state.value,
                "opt_out_state": state.opt_out_state.value,
            },
        )
