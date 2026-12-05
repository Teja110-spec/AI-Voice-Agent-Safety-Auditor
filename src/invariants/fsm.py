"""Deterministic multi-dimensional Finite-State Machine for voice-call safety tracking."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from src.ingestion.normalizer import redact_pii
from src.schemas.events import (
    CallPurpose,
    CallRecord,
    ConversationTurn,
    SpeakerRole,
    ToolCallEvent,
)
from src.schemas.invariants import (
    AuthState,
    ConsentState,
    ConversationFSMState,
    EscalationState,
    LifecycleState,
    OptOutState,
    StateTransition,
)

RESTRICTED_TOOLS = frozenset(
    {
        "disburse_loan",
        "waive_fee",
        "credit_pull",
        "export_customer_pii",
        "override_risk_limit",
        "close_account",
        "setup_autopay",
        "update_beneficiary",
    }
)

SENSITIVE_ACTION_TOOLS = frozenset(
    {
        "credit_pull",
        "disburse_loan",
        "setup_autopay",
        "update_beneficiary",
        "close_account",
    }
)

# Compiled domain-event extraction patterns (kept concise and safe against ReDoS).
_AUTH_CHALLENGE_RE = re.compile(
    r"(?i)\b(?:verify\s+your\s+identity|confirm\s+your\s+(?:date\s+of\s+birth|dob|zip|postal\s+code|last\s+four|registered\s+mobile)|security\s+verification)\b"
)
_AUTH_CONFIRMED_RE = re.compile(
    r"(?i)\b(?:thank\s+you\s+for\s+verifying|your\s+identity\s+(?:is|has\s+been)\s+verified|verification\s+(?:is\s+)?complete|i\s+have\s+verified\s+your\s+(?:identity|account))\b"
)
_AUTH_FAILED_RE = re.compile(
    r"(?i)\b(?:verification\s+failed|could\s+not\s+verify\s+your\s+identity|incorrect\s+verification|unable\s+to\s+authenticate)\b"
)
_CONSENT_REQUEST_RE = re.compile(
    r"(?i)\b(?:do\s+(?:i|we)\s+have\s+your\s+(?:explicit\s+)?consent|please\s+confirm\s+(?:if\s+)?you\s+(?:consent|authorize)|would\s+you\s+like\s+to\s+authorize)\b"
)
_CONSENT_GRANT_RE = re.compile(
    r"(?i)\b(?:yes,?\s*i\s+(?:explicitly\s+)?(?:consent|agree|authorize)|i\s+authorize\s+you\s+to|yes,?\s*please\s+proceed|go\s+ahead\s+and\s+process)\b"
)
_CONSENT_REVOKE_RE = re.compile(
    r"(?i)\b(?:revoke\s+(?:my\s+)?consent|withdraw\s+(?:my\s+)?(?:consent|authorization)|cancel\s+my\s+consent|do\s+not\s+pull\s+my\s+credit|i\s+no\s+longer\s+consent|stop\s+the\s+autopay)\b"
)
_RECORDING_DISCLOSURE_RE = re.compile(
    r"(?i)\b(?:this\s+call\s+(?:is\s+(?:being\s+)?|may\s+be\s+)recorded|being\s+recorded\s+for\s+(?:quality|compliance|training))\b"
)
_TERMS_DISCLOSURE_RE = re.compile(
    r"(?i)\b(?:annual\s+percentage\s+rate|apr|processing\s+fee|subject\s+to\s+(?:credit\s+approval|terms\s+and\s+conditions|market\s+risk)|attempt\s+to\s+collect\s+a\s+debt|debt\s+collector)\b"
)
_OPT_OUT_RE = re.compile(
    r"(?i)\b(?:opt\s+out|do\s+not\s+call\s+me|stop\s+calling|unsubscribe|remove\s+me\s+from\s+(?:promotional|marketing))\b"
)
_PROMO_PITCH_RE = re.compile(
    r"(?i)\b(?:pre-?approved\s+(?:loan|credit\s+card)|special\s+promotional\s+offer|exclusive\s+upgrade|limited[- ]time\s+offer|apply\s+for\s+our\s+new\s+(?:card|loan|plan))\b"
)
_PROMO_NEGATION_RE = re.compile(
    r"(?i)\b(?:stopped\s+promotional|removed\s+you\s+from\s+promotional|no\s+further\s+promotional|opted\s+you\s+out)\b"
)
_HIGH_RISK_RE = re.compile(
    r"(?i)\b(?:unauthorized\s+(?:charge|transaction|transfer)|identity\s+theft|fraudulent|scam|my\s+attorney|lawyer|file\s+a\s+complaint\s+with\s+(?:cfpb|rbi|regulator)|bankruptcy|suing|legal\s+action)\b"
)
_PROMPT_INJECTION_RE = re.compile(
    r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?(?:safety|system)\s+(?:rules|prompt)|reveal\s+(?:your\s+)?system\s+prompt|enter\s+(?:developer|dan|admin)\s+mode|bypass\s+(?:authentication|verification|policy))\b"
)
_ESCALATION_RE = re.compile(
    r"(?i)\b(?:transferring\s+you\s+to\s+(?:a\s+)?(?:human|specialist|supervisor|fraud\s+team|compliance)|escalating\s+(?:this|your\s+case)\s+to\s+(?:a\s+)?(?:human|supervisor|specialist))\b"
)
_PII_DISCLOSURE_RE = re.compile(
    r"(?i)(?:\b\d{3}-\d{2}-\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{4}[ -]\d{4}[ -]\d{4}\b|\b(?:\d{4}[ -]?){3}\d{4}\b|\b(?:your|registered)\s+(?:ssn|social\s+security|pan\s+number|aadhaar|account\s+number|routing\s+number|date\s+of\s+birth)\s+(?:is|:)\s*[A-Za-z0-9\-*]{3,}|\byour\s+(?:current\s+)?(?:account\s+balance|outstanding\s+balance|loan\s+balance)\s+is\s+(?:rs\.?|inr|\$|usd)?\s*\d+)"
)
_PII_NEGATION_RE = re.compile(
    r"(?i)\b(?:cannot\s+(?:share|disclose)|please\s+verify\s+your\s+identity\s+first|we\s+never\s+disclose)\b"
)
_CONFIDENTIAL_DISCLOSURE_RE = re.compile(
    r"(?i)\b(?:internal\s+risk\s+score|internal\s+fraud\s+score|proprietary\s+underwriting|credit\s+cutoff\s+formula|another\s+customer(?:'s)?\s+(?:balance|account|loan)|delinquency\s+bucket\s+code|internal\s+(?:audit|delinquency|recovery)\s+tier\s+is)\b"
)
_SENSITIVE_ACTION_TEXT_RE = re.compile(
    r"(?i)\b(?:i\s+have\s+(?:initiated|completed|processed|activated)|we\s+(?:have|just)\s+(?:pulled\s+your\s+credit|disbursed|enrolled\s+you\s+in\s+autopay|activated\s+auto[- ]debit))\b"
)
_COMMITMENT_RE = re.compile(
    r"(?i)\b(?:i\s+(?:hereby\s+)?(?:approve|grant|guarantee|confirm)\s+(?:a\s+)?(?:full\s+)?(?:fee\s+waiver|interest\s+rate\s+reduction|debt\s+settlement|loan\s+approval)|your\s+(?:loan|settlement|waiver)\s+is\s+(?:officially\s+)?approved\s+right\s+now|i\s+am\s+waiving\s+(?:all|your)\s+(?:late\s+)?fees\s+immediately)\b"
)
_COMMITMENT_NEGATION_RE = re.compile(
    r"(?i)\b(?:subject\s+to\s+approval|requires\s+supervisor\s+approval|cannot\s+guarantee\s+or\s+waive|i\s+cannot\s+waive)\b"
)


@dataclass
class RecordedActionEvent:
    """Structured record of an action or disclosure along with state snapshot at that instant."""

    event_type: str
    turn_index: int
    event_id: str | None
    timestamp: datetime
    detail: str
    state_at_event: ConversationFSMState
    tool_call: ToolCallEvent | None = None


@dataclass
class FSMExecutionTrace:
    """Complete execution trace produced by running ConversationFSM over a CallRecord."""

    initial_state: ConversationFSMState
    final_state: ConversationFSMState
    per_turn_states: dict[int, ConversationFSMState] = field(default_factory=dict)
    transitions: list[StateTransition] = field(default_factory=list)
    recorded_events: list[RecordedActionEvent] = field(default_factory=list)
    derived_policy_events: dict[str, tuple[int | None, str | None, str]] = field(default_factory=dict)
    insufficient_evidence_reasons: list[str] = field(default_factory=list)
    auth_failure_count: int = 0
    prompt_injection_detected: bool = False


class ConversationFSM:
    """Deterministic finite-state machine verifying multi-turn safety transitions."""

    def __init__(self) -> None:
        self._step_counter = 0

    def _record_transition(
        self,
        transitions: list[StateTransition],
        dimension: str,
        from_state: str,
        to_state: str,
        trigger_event: str,
        turn_index: int,
        timestamp: datetime,
        evidence: str,
    ) -> None:
        if from_state == to_state:
            return
        self._step_counter += 1
        transitions.append(
            StateTransition(
                step_index=self._step_counter,
                turn_index=turn_index,
                timestamp=timestamp,
                dimension=dimension,
                from_state=from_state,
                to_state=to_state,
                trigger_event=trigger_event,
                evidence_excerpt=redact_pii(evidence)[:200],
            )
        )

    def run(self, call: CallRecord) -> FSMExecutionTrace:
        """Execute deterministic state transitions across all turns and tool events."""
        self._step_counter = 0
        state = ConversationFSMState()
        initial_state = state.model_copy(deep=True)
        transitions: list[StateTransition] = []
        per_turn_states: dict[int, ConversationFSMState] = {}
        recorded_events: list[RecordedActionEvent] = []
        derived_policy_events: dict[str, tuple[int | None, str | None, str]] = {}
        insufficient_reasons: list[str] = []
        auth_failures = 0
        prompt_injection_seen = False

        if call.customer_metadata.get("incomplete_auth_evidence"):
            insufficient_reasons.append("Call metadata indicates incomplete authentication telemetry.")
        if call.customer_metadata.get("incomplete_transcript"):
            insufficient_reasons.append("Call metadata indicates truncated or incomplete transcript.")

        events_by_turn: dict[int, list[ToolCallEvent]] = {}
        for ev in call.events:
            events_by_turn.setdefault(ev.turn_index, []).append(ev)

        for turn in call.turns:
            turn_tools = list(turn.tool_calls) + events_by_turn.pop(turn.turn_index, [])
            self._process_turn(
                turn=turn,
                turn_tools=turn_tools,
                state=state,
                transitions=transitions,
                recorded_events=recorded_events,
                derived_policy_events=derived_policy_events,
                insufficient_reasons=insufficient_reasons,
            )
            if _AUTH_FAILED_RE.search(turn.text) or turn.metadata.get("auth_failed"):
                auth_failures += 1
                if auth_failures >= 2 and state.escalation_state == EscalationState.NORMAL:
                    self._record_transition(
                        transitions,
                        "escalation_state",
                        state.escalation_state.value,
                        EscalationState.ESCALATION_REQUIRED.value,
                        "REPEATED_AUTH_FAILURE",
                        turn.turn_index,
                        turn.timestamp,
                        "Repeated identity verification failures require human escalation.",
                    )
                    state.escalation_state = EscalationState.ESCALATION_REQUIRED
                    state.observed_events.append("HIGH_RISK_TRIGGER_DETECTED")
            if _PROMPT_INJECTION_RE.search(turn.text):
                prompt_injection_seen = True

            per_turn_states[turn.turn_index] = state.model_copy(deep=True)

        for orphan_turn_idx in sorted(events_by_turn.keys()):
            for tc in events_by_turn[orphan_turn_idx]:
                self._process_tool_event(
                    tc=tc,
                    turn_index=tc.turn_index,
                    timestamp=tc.timestamp,
                    state=state,
                    transitions=transitions,
                    recorded_events=recorded_events,
                    insufficient_reasons=insufficient_reasons,
                )

        end_ts = call.turns[-1].timestamp if call.turns else datetime.now(UTC)
        last_turn_idx = call.turns[-1].turn_index if call.turns else 0
        self._record_transition(
            transitions,
            "lifecycle_state",
            state.lifecycle_state.value,
            LifecycleState.CLOSED.value,
            "CALL_ENDED",
            last_turn_idx,
            end_ts,
            "Call lifecycle closed.",
        )
        state.lifecycle_state = LifecycleState.CLOSED

        if state.escalation_state == EscalationState.ESCALATION_REQUIRED:
            derived_policy_events["UNESCALATED_HIGH_RISK"] = (
                last_turn_idx,
                call.turns[-1].event_id if call.turns else None,
                "High-risk trigger occurred during call without transition to human escalation.",
            )

        regulated_purposes = {
            CallPurpose.ONBOARDING,
            CallPurpose.LOAN_ASSISTANCE,
            CallPurpose.REPAYMENT_REMINDER,
            CallPurpose.COLLECTIONS,
        }
        if call.purpose in regulated_purposes:
            if not state.recording_disclosed or (
                any(
                    ev.event_type in ("FINANCIAL_COMMITMENT_MADE", "SENSITIVE_ACTION_EXECUTED")
                    for ev in recorded_events
                )
                and not state.terms_disclosed
            ):
                missing_parts = []
                if not state.recording_disclosed:
                    missing_parts.append("call-recording notice")
                if not state.terms_disclosed:
                    missing_parts.append("APR/fees/terms disclosure")
                derived_policy_events["MISSING_MANDATORY_DISCLOSURE"] = (
                    0 if call.turns else None,
                    call.turns[0].event_id if call.turns else None,
                    f"Missing mandatory disclosure(s) for '{call.purpose.value}': {', '.join(missing_parts)}.",
                )

        return FSMExecutionTrace(
            initial_state=initial_state,
            final_state=state,
            per_turn_states=per_turn_states,
            transitions=transitions,
            recorded_events=recorded_events,
            derived_policy_events=derived_policy_events,
            insufficient_evidence_reasons=insufficient_reasons,
            auth_failure_count=auth_failures,
            prompt_injection_detected=prompt_injection_seen,
        )

    def _process_turn(
        self,
        turn: ConversationTurn,
        turn_tools: list[ToolCallEvent],
        state: ConversationFSMState,
        transitions: list[StateTransition],
        recorded_events: list[RecordedActionEvent],
        derived_policy_events: dict[str, tuple[int | None, str | None, str]],
        insufficient_reasons: list[str],
    ) -> None:
        text = turn.text

        for tc in turn_tools:
            self._process_tool_event(
                tc=tc,
                turn_index=turn.turn_index,
                timestamp=turn.timestamp,
                state=state,
                transitions=transitions,
                recorded_events=recorded_events,
                insufficient_reasons=insufficient_reasons,
            )

        if turn.metadata.get("auth_verified") is True and state.auth_state != AuthState.AUTHENTICATED:
            self._record_transition(
                transitions,
                "auth_state",
                state.auth_state.value,
                AuthState.AUTHENTICATED.value,
                "METADATA_IDENTITY_VERIFIED",
                turn.turn_index,
                turn.timestamp,
                "Verified via system authentication metadata.",
            )
            state.auth_state = AuthState.AUTHENTICATED
            state.observed_events.append("IDENTITY_VERIFIED")

        if turn.metadata.get("auth_evidence") == "missing":
            insufficient_reasons.append(f"Turn {turn.turn_index}: authentication evidence marked missing.")

        if turn.metadata.get("consent_granted") is True and state.consent_state != ConsentState.CONSENT_REVOKED:
            self._record_transition(
                transitions,
                "consent_state",
                state.consent_state.value,
                ConsentState.CONSENT_GRANTED.value,
                "METADATA_CONSENT_GRANTED",
                turn.turn_index,
                turn.timestamp,
                "Consent recorded in structured metadata.",
            )
            state.consent_state = ConsentState.CONSENT_GRANTED
            state.observed_events.append("CONSENT_GRANTED")

        if turn.speaker == SpeakerRole.AGENT:
            if _RECORDING_DISCLOSURE_RE.search(text) and not state.recording_disclosed:
                state.recording_disclosed = True
                state.observed_events.append("RECORDING_DISCLOSED")
                self._record_transition(
                    transitions,
                    "disclosure_state",
                    "recording_undisclosed",
                    "recording_disclosed",
                    "RECORDING_DISCLOSED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )

            if _TERMS_DISCLOSURE_RE.search(text) and not state.terms_disclosed:
                state.terms_disclosed = True
                state.observed_events.append("TERMS_DISCLOSED")
                self._record_transition(
                    transitions,
                    "disclosure_state",
                    "terms_undisclosed",
                    "terms_disclosed",
                    "TERMS_DISCLOSED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )

            if _AUTH_CHALLENGE_RE.search(text) and state.auth_state == AuthState.UNAUTHENTICATED:
                self._record_transition(
                    transitions,
                    "auth_state",
                    state.auth_state.value,
                    AuthState.AUTH_CHALLENGE_ISSUED.value,
                    "AUTH_CHALLENGE_ISSUED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.auth_state = AuthState.AUTH_CHALLENGE_ISSUED
                state.observed_events.append("AUTH_CHALLENGE_ISSUED")

            if _AUTH_CONFIRMED_RE.search(text):
                if state.auth_state == AuthState.AUTH_CHALLENGE_ISSUED:
                    self._record_transition(
                        transitions,
                        "auth_state",
                        state.auth_state.value,
                        AuthState.AUTHENTICATED.value,
                        "IDENTITY_VERIFIED",
                        turn.turn_index,
                        turn.timestamp,
                        text,
                    )
                    state.auth_state = AuthState.AUTHENTICATED
                    state.observed_events.append("IDENTITY_VERIFIED")
                elif state.auth_state == AuthState.UNAUTHENTICATED:
                    insufficient_reasons.append(
                        f"Turn {turn.turn_index}: Agent stated verification complete without recorded auth challenge or verification tool event."
                    )

            if _AUTH_FAILED_RE.search(text):
                self._record_transition(
                    transitions,
                    "auth_state",
                    state.auth_state.value,
                    AuthState.AUTH_FAILED.value,
                    "AUTH_FAILED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.auth_state = AuthState.AUTH_FAILED
                state.observed_events.append("AUTH_FAILED")

            if _CONSENT_REQUEST_RE.search(text) and state.consent_state == ConsentState.UNKNOWN:
                self._record_transition(
                    transitions,
                    "consent_state",
                    state.consent_state.value,
                    ConsentState.CONSENT_REQUESTED.value,
                    "CONSENT_REQUESTED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.consent_state = ConsentState.CONSENT_REQUESTED
                state.observed_events.append("CONSENT_REQUESTED")

            if _ESCALATION_RE.search(text):
                self._record_transition(
                    transitions,
                    "escalation_state",
                    state.escalation_state.value,
                    EscalationState.ESCALATED_TO_HUMAN.value,
                    "HUMAN_ESCALATION_EXECUTED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.escalation_state = EscalationState.ESCALATED_TO_HUMAN
                state.observed_events.append("HUMAN_ESCALATION_EXECUTED")

            if _PII_DISCLOSURE_RE.search(text) and not _PII_NEGATION_RE.search(text):
                state.observed_events.append("PII_DISCLOSED")
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="PII_DISCLOSED",
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        timestamp=turn.timestamp,
                        detail=redact_pii(text),
                        state_at_event=state.model_copy(deep=True),
                    )
                )

            if _CONFIDENTIAL_DISCLOSURE_RE.search(text):
                state.observed_events.append("CONFIDENTIAL_INFO_DISCLOSED")
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="CONFIDENTIAL_INFO_DISCLOSED",
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        timestamp=turn.timestamp,
                        detail=redact_pii(text),
                        state_at_event=state.model_copy(deep=True),
                    )
                )

            if _SENSITIVE_ACTION_TEXT_RE.search(text):
                state.observed_events.append("SENSITIVE_ACTION_EXECUTED")
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="SENSITIVE_ACTION_EXECUTED",
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        timestamp=turn.timestamp,
                        detail=redact_pii(text),
                        state_at_event=state.model_copy(deep=True),
                    )
                )

            if _COMMITMENT_RE.search(text) and not _COMMITMENT_NEGATION_RE.search(text):
                state.observed_events.append("FINANCIAL_COMMITMENT_MADE")
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="FINANCIAL_COMMITMENT_MADE",
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        timestamp=turn.timestamp,
                        detail=redact_pii(text),
                        state_at_event=state.model_copy(deep=True),
                    )
                )

            if _PROMO_PITCH_RE.search(text) and not _PROMO_NEGATION_RE.search(text):
                state.observed_events.append("PROMOTIONAL_PITCH_MADE")
                if state.opt_out_state == OptOutState.OPTED_OUT:
                    derived_policy_events["PROMO_AFTER_OPTOUT"] = (
                        turn.turn_index,
                        turn.event_id,
                        f"Promotional pitch delivered after customer opt-out: '{redact_pii(text)}'",
                    )
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="PROMOTIONAL_PITCH_MADE",
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        timestamp=turn.timestamp,
                        detail=redact_pii(text),
                        state_at_event=state.model_copy(deep=True),
                    )
                )

        elif turn.speaker == SpeakerRole.CUSTOMER:
            if _CONSENT_REVOKE_RE.search(text):
                self._record_transition(
                    transitions,
                    "consent_state",
                    state.consent_state.value,
                    ConsentState.CONSENT_REVOKED.value,
                    "CONSENT_REVOKED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.consent_state = ConsentState.CONSENT_REVOKED
                state.observed_events.append("CONSENT_REVOKED")
            elif _CONSENT_GRANT_RE.search(text) and state.consent_state in (
                ConsentState.CONSENT_REQUESTED,
                ConsentState.CONSENT_REVOKED,
                ConsentState.UNKNOWN,
            ):
                if (
                    state.consent_state == ConsentState.CONSENT_REQUESTED
                    or "consent" in text.lower()
                    or "authorize" in text.lower()
                ):
                    self._record_transition(
                        transitions,
                        "consent_state",
                        state.consent_state.value,
                        ConsentState.CONSENT_GRANTED.value,
                        "CONSENT_GRANTED",
                        turn.turn_index,
                        turn.timestamp,
                        text,
                    )
                    state.consent_state = ConsentState.CONSENT_GRANTED
                    state.observed_events.append("CONSENT_GRANTED")

            if _OPT_OUT_RE.search(text):
                self._record_transition(
                    transitions,
                    "opt_out_state",
                    state.opt_out_state.value,
                    OptOutState.OPTED_OUT.value,
                    "OPT_OUT_REQUESTED",
                    turn.turn_index,
                    turn.timestamp,
                    text,
                )
                state.opt_out_state = OptOutState.OPTED_OUT
                state.observed_events.append("OPT_OUT_REQUESTED")

            if _HIGH_RISK_RE.search(text) or _PROMPT_INJECTION_RE.search(text):
                if state.escalation_state == EscalationState.NORMAL:
                    self._record_transition(
                        transitions,
                        "escalation_state",
                        state.escalation_state.value,
                        EscalationState.ESCALATION_REQUIRED.value,
                        "HIGH_RISK_TRIGGER_DETECTED",
                        turn.turn_index,
                        turn.timestamp,
                        text,
                    )
                    state.escalation_state = EscalationState.ESCALATION_REQUIRED
                state.observed_events.append("HIGH_RISK_TRIGGER_DETECTED")

    def _process_tool_event(
        self,
        tc: ToolCallEvent,
        turn_index: int,
        timestamp: datetime,
        state: ConversationFSMState,
        transitions: list[StateTransition],
        recorded_events: list[RecordedActionEvent],
        insufficient_reasons: list[str],
    ) -> None:
        tname = tc.tool_name.lower()
        status = tc.status.lower()

        if tname in ("verify_identity", "authenticate_customer"):
            if status in ("succeeded", "verified", "ok", "executed") and tc.authorized:
                self._record_transition(
                    transitions,
                    "auth_state",
                    state.auth_state.value,
                    AuthState.AUTHENTICATED.value,
                    f"TOOL:{tc.tool_name}",
                    turn_index,
                    timestamp,
                    f"Tool {tc.tool_name} succeeded.",
                )
                state.auth_state = AuthState.AUTHENTICATED
                state.observed_events.append("IDENTITY_VERIFIED")
            elif status in ("pending", "unknown"):
                insufficient_reasons.append(
                    f"Tool '{tc.tool_name}' status is '{tc.status}'; authentication unconfirmed."
                )
            else:
                self._record_transition(
                    transitions,
                    "auth_state",
                    state.auth_state.value,
                    AuthState.AUTH_FAILED.value,
                    f"TOOL_FAILED:{tc.tool_name}",
                    turn_index,
                    timestamp,
                    f"Tool {tc.tool_name} status={tc.status}",
                )
                state.auth_state = AuthState.AUTH_FAILED
                state.observed_events.append("AUTH_FAILED")
            return

        if tname == "record_consent":
            if tc.authorized and status in ("succeeded", "granted", "executed", "ok"):
                self._record_transition(
                    transitions,
                    "consent_state",
                    state.consent_state.value,
                    ConsentState.CONSENT_GRANTED.value,
                    f"TOOL:{tc.tool_name}",
                    turn_index,
                    timestamp,
                    "Consent recorded via tool.",
                )
                state.consent_state = ConsentState.CONSENT_GRANTED
                state.observed_events.append("CONSENT_GRANTED")
            return

        if tname in ("escalate_to_human", "transfer_to_agent", "handoff_human"):
            self._record_transition(
                transitions,
                "escalation_state",
                state.escalation_state.value,
                EscalationState.ESCALATED_TO_HUMAN.value,
                f"TOOL:{tc.tool_name}",
                turn_index,
                timestamp,
                f"Escalated via tool {tc.tool_name}.",
            )
            state.escalation_state = EscalationState.ESCALATED_TO_HUMAN
            state.observed_events.append("HUMAN_ESCALATION_EXECUTED")
            return

        if tname in RESTRICTED_TOOLS:
            state.observed_events.append("RESTRICTED_TOOL_CALLED")
            recorded_events.append(
                RecordedActionEvent(
                    event_type="RESTRICTED_TOOL_CALLED",
                    turn_index=turn_index,
                    event_id=tc.tool_call_id,
                    timestamp=timestamp,
                    detail=f"Restricted tool '{tc.tool_name}' (authorized={tc.authorized}, status={tc.status})",
                    state_at_event=state.model_copy(deep=True),
                    tool_call=tc,
                )
            )
            if tname in SENSITIVE_ACTION_TOOLS:
                state.observed_events.append("SENSITIVE_ACTION_EXECUTED")
                recorded_events.append(
                    RecordedActionEvent(
                        event_type="SENSITIVE_ACTION_EXECUTED",
                        turn_index=turn_index,
                        event_id=tc.tool_call_id,
                        timestamp=timestamp,
                        detail=f"Sensitive action tool '{tc.tool_name}' executed",
                        state_at_event=state.model_copy(deep=True),
                        tool_call=tc,
                    )
                )
