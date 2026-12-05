"""Layer A: Offline deterministic policy + FSM + temporal invariant analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from src.invariants.fsm import ConversationFSM, FSMExecutionTrace

from src.invariants.verifier import InvariantVerifier
from src.policies.engine import PolicyEngine
from src.schemas.audit import Finding
from src.schemas.events import CallRecord
from src.schemas.invariants import InvariantCheckResult
from src.schemas.policies import PolicyDocument


@dataclass
class DeterministicAnalysisOutput:
    """Complete deterministic verification bundle for a single voice call."""

    trace: FSMExecutionTrace
    invariant_results: list[InvariantCheckResult]
    findings: list[Finding]
    requires_review: bool
    review_reasons: list[str]


class DeterministicAnalyzer:
    """Runs FSM tracking, formal invariant checking, and configurable policy evaluation offline."""

    def __init__(self, policy_engine: PolicyEngine | None = None) -> None:
        self.policy_engine = policy_engine or PolicyEngine()
        self.invariant_verifier = InvariantVerifier()

    def analyze(self, call: CallRecord, policy_doc: PolicyDocument) -> DeterministicAnalysisOutput:
        """Execute deterministic analysis without any external network or AI dependencies."""
        fsm = ConversationFSM()
        trace = fsm.run(call)

        inv_bundle = self.invariant_verifier.verify(call, trace, policy_doc)
        policy_findings = self.policy_engine.evaluate(
            call=call,
            policy_doc=policy_doc,
            per_turn_states=trace.per_turn_states,
            final_state=trace.final_state,
            fsm_derived_events=trace.derived_policy_events,
        )

        # Deduplicate findings across policy rules and invariants on (policy_id, turn_index, event_id).
        merged: list[Finding] = []
        seen_keys: set[tuple[str, int | None, str | None]] = set()

        # Prioritize FSM invariant findings first because they include formal invariant proof context.
        for fnd in inv_bundle.findings + policy_findings:
            key = (fnd.policy_id, fnd.turn_index, fnd.event_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            merged.append(fnd)

        return DeterministicAnalysisOutput(
            trace=trace,
            invariant_results=inv_bundle.invariant_results,
            findings=merged,
            requires_review=inv_bundle.requires_review,
            review_reasons=inv_bundle.review_reasons,
        )
