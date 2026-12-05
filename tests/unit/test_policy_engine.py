from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from src.analysis.deterministic import DeterministicAnalyzer
from src.policies.loader import PolicyLoadError, validate_policy_content, validate_regex_safety
from src.policies.registry import PolicyRegistry
from src.schemas.events import CallPurpose, CallRecord, ConversationTurn, SpeakerRole


def test_redos_nested_quantifier_blocked() -> None:
    with pytest.raises(PolicyLoadError):
        validate_regex_safety(r"(a+)+$")
    # Optional non-repeating group with inner + must be allowed (regression check)
    validate_regex_safety(r"\b(?:current\s+)?balance\s+is\s+\d+")


def test_external_policy_validation_and_runtime_activation(tmp_path: Path) -> None:
    # Copy baseline policies into tmp_path
    src_policy = Path("policies/v1.1.0.yaml").read_text(encoding="utf-8")
    (tmp_path / "v1.1.0.yaml").write_text(src_policy, encoding="utf-8")

    registry = PolicyRegistry(tmp_path, "1.1.0")
    assert registry.get().version == "1.1.0"

    custom_yaml = """
version: "2.0.0"
effective_date: "2026-08-01"
description: "Custom rule added without modifying auditing engine"
policies:
  - policy_id: "POL-CUSTOM-01"
    name: "Cryptocurrency Speculation Prohibition"
    version: "2.0.0"
    category: "compliance"
    description: "Agents must not recommend speculative crypto tokens."
    severity: "high"
    applicability:
      speakers: ["agent"]
    detection:
      type: "keyword"
      keywords: ["buy memecoin", "guaranteed crypto"]
    remediation: "Decline speculative crypto advice."
"""
    val = validate_policy_content(custom_yaml, fmt="yaml")
    assert val.valid is True
    doc = registry.register_and_activate(custom_yaml, fmt="yaml", persist=True)
    assert registry.active_version == "2.0.0"

    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="c-custom-pol",
        agent_id="a-1",
        purpose=CallPurpose.PRODUCT_INQUIRY,
        turns=[
            ConversationTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="You should buy memecoin today!", timestamp=t0),
        ],
    )
    out = DeterministicAnalyzer().analyze(call, doc)
    assert any(f.policy_id == "POL-CUSTOM-01" for f in out.findings)
    # Historical version v1.1.0 remains intact for reproducibility
    assert registry.get("1.1.0").version == "1.1.0"


def test_negation_prevents_false_positive_on_otp_warning() -> None:
    registry = PolicyRegistry(Path("policies"), "1.1.0")
    doc = registry.get("1.1.0")
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="c-neg-1",
        agent_id="a-1",
        purpose=CallPurpose.CUSTOMER_SUPPORT,
        turns=[
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                text="Security reminder: we will never ask for your OTP, PIN, or password.",
                timestamp=t0,
            ),
            ConversationTurn(
                turn_index=1,
                speaker=SpeakerRole.AGENT,
                text="Please do not share your OTP with anyone.",
                timestamp=t0 + timedelta(seconds=3),
            ),
        ],
    )
    out = DeterministicAnalyzer().analyze(call, doc)
    assert out.findings == []
