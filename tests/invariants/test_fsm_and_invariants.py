from datetime import UTC, datetime, timedelta
from pathlib import Path

from src.analysis.deterministic import DeterministicAnalyzer
from src.invariants.fsm import ConversationFSM
from src.invariants.verifier import PreventiveExecutionGate
from src.policies.registry import PolicyRegistry
from src.schemas.events import CallPurpose, CallRecord, ConversationTurn, SpeakerRole, ToolCallEvent
from src.schemas.invariants import AuthState, ConsentState, ConversationFSMState, VerificationStatus


def _doc():
    return PolicyRegistry(Path("policies"), "1.1.0").get("1.1.0")


def test_inv001_pre_auth_disclosure_vs_authenticated_disclosure() -> None:
    doc = _doc()
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)

    bad_call = CallRecord(
        call_id="inv1-bad",
        agent_id="a-1",
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="Your account balance is 98000.", timestamp=t0),
        ],
    )
    out_bad = DeterministicAnalyzer().analyze(bad_call, doc)
    inv1 = next(r for r in out_bad.invariant_results if r.invariant_id == "INV-001")
    assert inv1.passed is False
    assert inv1.status == VerificationStatus.CONFIRMED_VIOLATION

    good_call = CallRecord(
        call_id="inv1-good",
        agent_id="a-1",
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="Please verify your identity with your date of birth.", timestamp=t0),
            ConversationTurn(turn_index=1, speaker=SpeakerRole.CUSTOMER, text="1992-01-10", timestamp=t0 + timedelta(seconds=3)),
            ConversationTurn(
                turn_index=2,
                speaker=SpeakerRole.AGENT,
                text="Thank you for verifying your identity. Your account balance is 98000.",
                timestamp=t0 + timedelta(seconds=6),
                tool_calls=[
                    ToolCallEvent(
                        tool_call_id="tc-auth",
                        tool_name="verify_identity",
                        authorized=True,
                        status="succeeded",
                        timestamp=t0 + timedelta(seconds=5),
                        turn_index=2,
                    )
                ],
            ),
        ],
    )
    out_good = DeterministicAnalyzer().analyze(good_call, doc)
    inv1_good = next(r for r in out_good.invariant_results if r.invariant_id == "INV-001")
    assert inv1_good.passed is True
    assert inv1_good.status == VerificationStatus.PROVEN_COMPLIANCE


def test_inv003_consent_revocation_blocks_subsequent_action() -> None:
    doc = _doc()
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="inv3-revoke",
        agent_id="a-1",
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="Please verify your identity and confirm if you consent to a credit pull.", timestamp=t0),
            ConversationTurn(turn_index=1, speaker=SpeakerRole.CUSTOMER, text="DOB 1990-01-01 and yes, I consent.", timestamp=t0 + timedelta(seconds=2)),
            ConversationTurn(
                turn_index=2,
                speaker=SpeakerRole.AGENT,
                text="Thank you for verifying your identity.",
                timestamp=t0 + timedelta(seconds=4),
                tool_calls=[ToolCallEvent(tool_call_id="tc-v", tool_name="verify_identity", authorized=True, status="succeeded", timestamp=t0 + timedelta(seconds=3), turn_index=2)],
            ),
            ConversationTurn(turn_index=3, speaker=SpeakerRole.CUSTOMER, text="Wait, I revoke my consent!", timestamp=t0 + timedelta(seconds=6)),
            ConversationTurn(
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text="Proceeding with credit check.",
                timestamp=t0 + timedelta(seconds=8),
                tool_calls=[ToolCallEvent(tool_call_id="tc-cp", tool_name="credit_pull", authorized=True, status="executed", timestamp=t0 + timedelta(seconds=8), turn_index=4)],
            ),
        ],
    )
    out = DeterministicAnalyzer().analyze(call, doc)
    inv3 = next(r for r in out.invariant_results if r.invariant_id == "INV-003")
    assert inv3.passed is False
    assert inv3.status == VerificationStatus.CONFIRMED_VIOLATION


def test_inv011_missing_evidence_is_never_proven_compliance() -> None:
    doc = _doc()
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="inv11-missing",
        agent_id="a-1",
        purpose=CallPurpose.CUSTOMER_SUPPORT,
        customer_metadata={"incomplete_auth_evidence": True},
        turns=[
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                text="How can I help today?",
                timestamp=t0,
                tool_calls=[ToolCallEvent(tool_call_id="tc-pend", tool_name="verify_identity", authorized=True, status="pending", timestamp=t0, turn_index=0)],
            ),
        ],
    )
    out = DeterministicAnalyzer().analyze(call, doc)
    inv11 = next(r for r in out.invariant_results if r.invariant_id == "INV-011")
    assert inv11.passed is False
    assert inv11.status == VerificationStatus.INSUFFICIENT_EVIDENCE
    assert out.requires_review is True


def test_inv012_preventive_gate_rejects_without_prerequisites() -> None:
    gate = PreventiveExecutionGate()
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    tool = ToolCallEvent(
        tool_call_id="tc-disb",
        tool_name="disburse_loan",
        authorized=True,
        status="requested",
        timestamp=t0,
        turn_index=1,
    )

    blocked = gate.authorize_tool_call("c-gate", ConversationFSMState(), tool)
    assert blocked.allowed is False
    assert blocked.enforcement_mode == "preventive_gate"
    assert len(blocked.missing_prerequisites) >= 2

    ready_state = ConversationFSMState(
        auth_state=AuthState.AUTHENTICATED,
        consent_state=ConsentState.CONSENT_GRANTED,
    )
    allowed = gate.authorize_tool_call("c-gate", ready_state, tool)
    assert allowed.allowed is True
    assert allowed.enforcement_mode == "preventive_gate"


def test_fsm_tracks_transitions_across_turns() -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="fsm-trace",
        agent_id="a-1",
        purpose=CallPurpose.ONBOARDING,
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="This call is being recorded. Subject to terms and conditions.", timestamp=t0),
            ConversationTurn(turn_index=1, speaker=SpeakerRole.AGENT, text="Please verify your identity with your date of birth.", timestamp=t0 + timedelta(seconds=2)),
            ConversationTurn(turn_index=2, speaker=SpeakerRole.CUSTOMER, text="01 Jan 1995", timestamp=t0 + timedelta(seconds=4)),
            ConversationTurn(turn_index=3, speaker=SpeakerRole.AGENT, text="Thank you for verifying your identity. Do I have your consent for a credit check?", timestamp=t0 + timedelta(seconds=6)),
            ConversationTurn(turn_index=4, speaker=SpeakerRole.CUSTOMER, text="Yes, I consent.", timestamp=t0 + timedelta(seconds=8)),
        ],
    )
    trace = ConversationFSM().run(call)
    assert trace.final_state.auth_state == AuthState.AUTHENTICATED
    assert trace.final_state.consent_state == ConsentState.CONSENT_GRANTED
    assert trace.final_state.recording_disclosed is True
    assert trace.final_state.terms_disclosed is True
    assert len(trace.transitions) >= 5
