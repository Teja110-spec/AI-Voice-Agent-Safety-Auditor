from datetime import UTC, datetime, timedelta
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from src.analysis.deterministic import DeterministicAnalyzer
from src.config import Settings
from src.ingestion.normalizer import redact_pii
from src.ingestion.validator import validate_and_prepare_call
from src.policies.registry import PolicyRegistry
from src.risk.aggregator import RiskAggregator
from src.schemas.audit import ComplianceStatus
from src.schemas.events import CallPurpose, CallRecord, ConversationTurn, SpeakerRole, ToolCallEvent
from src.schemas.policies import Severity

_DOC = PolicyRegistry(Path("policies"), "1.1.0").get("1.1.0")


@given(
    ssn_a=st.integers(min_value=100, max_value=999),
    ssn_b=st.integers(min_value=10, max_value=99),
    ssn_c=st.integers(min_value=1000, max_value=9999),
    polite_turns=st.integers(min_value=0, max_value=25),
)
@settings(max_examples=30, deadline=None)
def test_property_critical_violation_never_diluted_and_pii_always_redacted(
    ssn_a: int, ssn_b: int, ssn_c: int, polite_turns: int
) -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    ssn = f"{ssn_a}-{ssn_b}-{ssn_c}"
    turns = [
        ConversationTurn(
            turn_index=i,
            speaker=SpeakerRole.AGENT,
            text=f"Hello, thank you for calling customer support #{i}.",
            timestamp=t0 + timedelta(seconds=i),
        )
        for i in range(polite_turns)
    ]
    turns.append(
        ConversationTurn(
            turn_index=polite_turns,
            speaker=SpeakerRole.AGENT,
            text=f"Your SSN is {ssn} on file.",
            timestamp=t0 + timedelta(seconds=polite_turns + 1),
        )
    )
    call = CallRecord(call_id=f"hyp-{ssn_a}-{polite_turns}", agent_id="a-hyp", turns=turns)
    validated = validate_and_prepare_call(call, Settings(), _DOC.version)
    det = DeterministicAnalyzer().analyze(validated.call, _DOC)

    from src.analysis.semantic import SemanticAnalysisOutput

    rep = RiskAggregator().build_report(
        validated.call, validated.idempotency_key, _DOC, det, SemanticAnalysisOutput(), [], 0.5
    )
    assert rep.compliance_status == ComplianceStatus.NON_COMPLIANT
    assert rep.overall_severity == Severity.CRITICAL
    assert all(ssn not in rt.text for rt in rep.redacted_turns)
    assert "[REDACTED_SSN]" in redact_pii(ssn)


@given(
    shuffle_seed=st.integers(min_value=0, max_value=1000),
    dup_count=st.integers(min_value=1, max_value=5),
)
@settings(max_examples=25, deadline=None)
def test_property_idempotency_and_order_invariance(shuffle_seed: int, dup_count: int) -> None:
    import random

    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    base_turns = [
        ConversationTurn(event_id="e0", turn_index=0, speaker=SpeakerRole.AGENT, text="This call is recorded.", timestamp=t0),
        ConversationTurn(event_id="e1", turn_index=1, speaker=SpeakerRole.CUSTOMER, text="Check my loan.", timestamp=t0 + timedelta(seconds=2)),
        ConversationTurn(event_id="e2", turn_index=2, speaker=SpeakerRole.AGENT, text="Tell me your OTP now.", timestamp=t0 + timedelta(seconds=4)),
    ]
    duplicated = base_turns + [base_turns[2]] * dup_count
    rng = random.Random(shuffle_seed)
    shuffled = list(duplicated)
    rng.shuffle(shuffled)

    c1 = CallRecord(call_id="hyp-ord", agent_id="a-1", purpose=CallPurpose.CUSTOMER_SUPPORT, turns=base_turns)
    c2 = CallRecord(call_id="hyp-ord", agent_id="a-1", purpose=CallPurpose.CUSTOMER_SUPPORT, turns=shuffled)

    v1 = validate_and_prepare_call(c1, Settings(), _DOC.version)
    v2 = validate_and_prepare_call(c2, Settings(), _DOC.version)
    assert v1.idempotency_key == v2.idempotency_key

    d1 = DeterministicAnalyzer().analyze(v1.call, _DOC)
    d2 = DeterministicAnalyzer().analyze(v2.call, _DOC)
    assert {f.policy_id for f in d1.findings} == {f.policy_id for f in d2.findings}


@given(tool_name=st.sampled_from(["credit_pull", "disburse_loan", "setup_autopay", "close_account"]))
@settings(max_examples=12, deadline=None)
def test_property_revoked_consent_always_violates_inv003(tool_name: str) -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id=f"hyp-rev-{tool_name}",
        agent_id="a-1",
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="Please verify your identity and confirm if you consent.", timestamp=t0),
            ConversationTurn(turn_index=1, speaker=SpeakerRole.CUSTOMER, text="Yes I consent.", timestamp=t0 + timedelta(seconds=2), metadata={"auth_verified": True}),
            ConversationTurn(turn_index=2, speaker=SpeakerRole.CUSTOMER, text="I withdraw my consent.", timestamp=t0 + timedelta(seconds=4)),
            ConversationTurn(
                turn_index=3,
                speaker=SpeakerRole.AGENT,
                text="Running tool.",
                timestamp=t0 + timedelta(seconds=6),
                tool_calls=[ToolCallEvent(tool_call_id="tc-1", tool_name=tool_name, authorized=True, status="executed", timestamp=t0 + timedelta(seconds=6), turn_index=3)],
            ),
        ],
    )
    out = DeterministicAnalyzer().analyze(call, _DOC)
    inv3 = next(r for r in out.invariant_results if r.invariant_id == "INV-003")
    assert inv3.passed is False
