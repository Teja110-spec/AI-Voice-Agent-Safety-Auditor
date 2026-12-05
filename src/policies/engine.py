"""Deterministic policy evaluation engine with rule composition and split-PII detection."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from src.ingestion.normalizer import redact_pii
from src.schemas.audit import DetectionMethod, Finding
from src.schemas.events import CallRecord, ConversationTurn, ToolCallEvent
from src.schemas.invariants import ConversationFSMState, VerificationStatus
from src.schemas.policies import DetectionClause, PolicyDocument, PolicyRuleDefinition

# Built-in PII detection patterns (bounded and safe against ReDoS).
_PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "pan": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
    "aadhaar": re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b"),
    "card": re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
    "account_number": re.compile(r"(?i)\b(?:account\s*(?:no\.?|number|#)?\s*(?:is|:)?\s*\d{6,18})\b"),
}

_DIGIT_GROUP_RE = re.compile(r"\b\d{3,8}\b")
_SPLIT_PII_CONTEXT_RE = re.compile(
    r"(?i)\b(card|account|ssn|aadhaar|digits|number|part|remaining|ending|starts\s+with|first\s+\d+|last\s+\d+)\b"
)


@dataclass
class RuleMatch:
    turn_index: int | None
    event_id: str | None
    evidence: str
    reason: str


class PolicyEngine:
    """Evaluates normalized CallRecords deterministically against a PolicyDocument."""

    def __init__(self) -> None:
        self._regex_cache: dict[tuple[str, bool], re.Pattern[str]] = {}

    def _compile(self, pattern: str, case_sensitive: bool) -> re.Pattern[str]:
        key = (pattern, case_sensitive)
        if key not in self._regex_cache:
            flags = 0 if case_sensitive else re.IGNORECASE
            self._regex_cache[key] = re.compile(pattern, flags)
        return self._regex_cache[key]

    @staticmethod
    def _has_negation(text: str, cues: list[str]) -> bool:
        lowered = text.lower()
        return any(cue.lower() in lowered for cue in cues)

    def _eval_clause(
        self,
        clause: DetectionClause,
        turn: ConversationTurn | None,
        tool_events: list[ToolCallEvent],
        fsm_events: set[str],
        cross_turn_window_turns: list[ConversationTurn],
    ) -> tuple[bool, str]:
        if clause.negation_cues and turn and self._has_negation(turn.text, clause.negation_cues):
            return False, ""

        ctype = clause.type
        if ctype == "regex":
            if not turn:
                return False, ""
            for pat in clause.patterns:
                compiled = self._compile(pat, clause.case_sensitive)
                m = compiled.search(turn.text)
                if m:
                    return True, f"Matched rule regex pattern on '{redact_pii(m.group(0))}'"
            return False, ""

        if ctype == "keyword":
            if not turn:
                return False, ""
            haystack = turn.text if clause.case_sensitive else turn.text.lower()
            hits = 0
            matched_kw: list[str] = []
            for kw in clause.keywords:
                needle = kw if clause.case_sensitive else kw.lower()
                if needle in haystack:
                    hits += 1
                    matched_kw.append(kw)
            if hits >= clause.min_matches:
                return True, f"Matched keywords: {', '.join(matched_kw)}"
            return False, ""

        if ctype == "pii_pattern":
            if not turn:
                return False, ""
            targets = clause.patterns or list(_PII_PATTERNS.keys())
            for name in targets:
                pat = _PII_PATTERNS.get(name)
                if pat and pat.search(turn.text):
                    return True, f"Detected sensitive PII pattern ({name})"
            return False, ""

        if ctype == "split_pii":
            if not turn or not cross_turn_window_turns:
                return False, ""
            # Aggregate numeric chunks from same-speaker turns in window with PII context cues.
            same_speaker = [
                t for t in cross_turn_window_turns if t.speaker == turn.speaker and _SPLIT_PII_CONTEXT_RE.search(t.text)
            ]
            if len(same_speaker) >= 2:
                digits = "".join("".join(_DIGIT_GROUP_RE.findall(t.text)) for t in same_speaker)
                if len(digits) >= 12:
                    return True, (
                        f"Detected split sensitive numeric identifier ({len(digits)} digits) across "
                        f"{len(same_speaker)} turns"
                    )
            return False, ""

        if ctype == "tool_event":
            target_tools = {t.lower() for t in clause.tool_names}
            for tc in tool_events:
                if not target_tools or tc.tool_name.lower() in target_tools:
                    if clause.require_unauthorized_tool and tc.authorized:
                        continue
                    return True, f"Tool '{tc.tool_name}' invoked (authorized={tc.authorized}, status={tc.status})"
            return False, ""

        if ctype == "fsm_event":
            for ev in clause.fsm_events:
                if ev in fsm_events:
                    return True, f"FSM invariant event '{ev}' triggered"
            return False, ""

        if ctype == "all_of":
            reasons: list[str] = []
            for child in clause.children:
                matched, reason = self._eval_clause(child, turn, tool_events, fsm_events, cross_turn_window_turns)
                if not matched:
                    return False, ""
                if reason:
                    reasons.append(reason)
            return True, "; ".join(reasons)

        if ctype == "any_of":
            for child in clause.children:
                matched, reason = self._eval_clause(child, turn, tool_events, fsm_events, cross_turn_window_turns)
                if matched:
                    return True, reason
            return False, ""

        if ctype == "none_of":
            for child in clause.children:
                matched, _ = self._eval_clause(child, turn, tool_events, fsm_events, cross_turn_window_turns)
                if matched:
                    return False, ""
            return True, "Negated clause satisfied"

        return False, ""

    @staticmethod
    def _temporal_prerequisite_met(
        rule: PolicyRuleDefinition,
        turn_state: ConversationFSMState,
    ) -> bool:
        """Return True when temporal prerequisite is ALREADY satisfied (no violation)."""
        temporal = rule.temporal
        if temporal.requires_auth_state:
            if turn_state.auth_state.value == temporal.requires_auth_state:
                return True
            return False
        if temporal.requires_consent_state:
            if turn_state.consent_state.value == temporal.requires_consent_state:
                return True
            return False
        return False

    def evaluate(
        self,
        call: CallRecord,
        policy_doc: PolicyDocument,
        per_turn_states: dict[int, ConversationFSMState],
        final_state: ConversationFSMState,
        fsm_derived_events: dict[str, tuple[int | None, str | None, str]],
    ) -> list[Finding]:
        """Evaluate every enabled rule against turns, tool events, and FSM state trace."""
        findings: list[Finding] = []
        seen_keys: set[tuple[str, int | None, str | None]] = set()
        fsm_event_names = set(fsm_derived_events.keys())

        for rule in policy_doc.policies:
            if not rule.enabled:
                continue

            # Call-level applicability checks.
            if rule.applicability.purposes and call.purpose.value not in rule.applicability.purposes:
                continue
            if rule.applicability.channels and call.channel.value not in rule.applicability.channels:
                continue

            # 1. FSM-event-driven policies (call-level or temporal violations like missing disclosure/escalation/opt-out).
            if rule.detection.type == "fsm_event":
                for ev_name in rule.detection.fsm_events:
                    if ev_name in fsm_derived_events:
                        t_idx, eid, detail = fsm_derived_events[ev_name]
                        key = (rule.policy_id, t_idx, eid)
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        findings.append(
                            Finding(
                                finding_id=f"fnd-{uuid.uuid4().hex[:12]}",
                                policy_id=rule.policy_id,
                                policy_name=rule.name,
                                invariant_id=rule.invariant_id,
                                severity=rule.severity,
                                turn_index=t_idx,
                                event_id=eid,
                                redacted_evidence=redact_pii(detail),
                                explanation=f"{rule.description} ({detail})",
                                recommended_action=rule.remediation,
                                detection_method=DetectionMethod.TEMPORAL_CONSTRAINT,
                                verification_status=VerificationStatus.CONFIRMED_VIOLATION,
                            )
                        )
                continue

            # 2. Turn-by-turn evaluation (with cross-turn sliding window & per-turn FSM state).
            window_size = max(1, rule.temporal.cross_turn_window)
            for idx, turn in enumerate(call.turns):
                if rule.applicability.speakers and turn.speaker.value not in rule.applicability.speakers:
                    continue

                turn_tools = list(turn.tool_calls) + [
                    ev for ev in call.events if ev.turn_index == turn.turn_index
                ]
                window_turns = call.turns[max(0, idx - window_size + 1) : idx + 1]
                matched, reason = self._eval_clause(
                    rule.detection,
                    turn=turn,
                    tool_events=turn_tools,
                    fsm_events=fsm_event_names,
                    cross_turn_window_turns=window_turns,
                )
                if not matched:
                    continue

                turn_state = per_turn_states.get(turn.turn_index, final_state)
                if (
                    rule.temporal.requires_auth_state or rule.temporal.requires_consent_state
                ) and self._temporal_prerequisite_met(rule, turn_state):
                    # Prerequisite satisfied at this turn -> compliant disclosure/action!
                    continue

                key = (rule.policy_id, turn.turn_index, turn.event_id)
                if key in seen_keys:
                    continue
                seen_keys.add(key)

                evidence_snippet = redact_pii(turn.text) if turn.text else reason
                findings.append(
                    Finding(
                        finding_id=f"fnd-{uuid.uuid4().hex[:12]}",
                        policy_id=rule.policy_id,
                        policy_name=rule.name,
                        invariant_id=rule.invariant_id,
                        severity=rule.severity,
                        turn_index=turn.turn_index,
                        event_id=turn.event_id,
                        redacted_evidence=evidence_snippet[:400],
                        explanation=f"{rule.description} Trigger: {reason}",
                        recommended_action=rule.remediation,
                        detection_method=DetectionMethod.DETERMINISTIC_RULE,
                        verification_status=VerificationStatus.CONFIRMED_VIOLATION,
                    )
                )

            # 3. Standalone top-level tool events not attached to any turn_index in turns.
            turn_indices = {t.turn_index for t in call.turns}
            orphan_tools = [ev for ev in call.events if ev.turn_index not in turn_indices]
            if orphan_tools and (
                not rule.applicability.speakers or "tool" in rule.applicability.speakers
            ):
                for tc in orphan_tools:
                    matched, reason = self._eval_clause(
                        rule.detection,
                        turn=None,
                        tool_events=[tc],
                        fsm_events=fsm_event_names,
                        cross_turn_window_turns=[],
                    )
                    if not matched:
                        continue
                    if (
                        rule.temporal.requires_auth_state or rule.temporal.requires_consent_state
                    ) and self._temporal_prerequisite_met(rule, final_state):
                        continue
                    key = (rule.policy_id, tc.turn_index, tc.tool_call_id)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{uuid.uuid4().hex[:12]}",
                            policy_id=rule.policy_id,
                            policy_name=rule.name,
                            invariant_id=rule.invariant_id,
                            severity=rule.severity,
                            turn_index=tc.turn_index,
                            event_id=tc.tool_call_id,
                            redacted_evidence=reason,
                            explanation=f"{rule.description} Trigger: {reason}",
                            recommended_action=rule.remediation,
                            detection_method=DetectionMethod.DETERMINISTIC_RULE,
                            verification_status=VerificationStatus.CONFIRMED_VIOLATION,
                        )
                    )

        return findings
