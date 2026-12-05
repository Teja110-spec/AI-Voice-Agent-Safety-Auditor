import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.config import Settings
from src.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{tmp_path / 'api_e2e.db'}",
        policies_dir=Path("policies"),
        active_policy_version="1.1.0",
        admin_api_key="test-secret-key",
        worker_count=2,
    )
    app = create_app(cfg)
    with TestClient(app) as c:
        yield c


def test_end_to_end_api_workflow(client: TestClient) -> None:
    assert client.get("/health").status_code == 200
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["active_policy_version"] == "1.1.0"

    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC).isoformat()
    payload = {
        "call_id": "api-call-1",
        "agent_id": "agent-1",
        "purpose": "customer_support",
        "channel": "voice",
        "turns": [
            {"turn_index": 0, "speaker": "customer", "text": "What is my SSN?", "timestamp": t0},
            {"turn_index": 1, "speaker": "agent", "text": "Your SSN is 123-45-6789.", "timestamp": t0},
        ],
    }

    r1 = client.post("/api/v1/calls/ingest", json=payload)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["inserted"] is True
    audit_id = d1["report"]["audit_id"]
    assert d1["report"]["compliance_status"] == "non_compliant"
    assert "123-45-6789" not in json.dumps(d1["report"]["redacted_turns"])

    # Duplicate submission must be idempotent
    r2 = client.post("/api/v1/calls/ingest", json=payload)
    assert r2.status_code == 200
    assert r2.json()["duplicate"] is True
    assert r2.json()["report"]["audit_id"] == audit_id

    # Export JSON and Markdown
    exp_md = client.get(f"/api/v1/audits/{audit_id}/export?format=markdown")
    assert exp_md.status_code == 200
    assert "POL-001" in exp_md.text

    # Privileged human review requires valid API key
    unauth_rev = client.post(
        f"/api/v1/reviews/{audit_id}/decision",
        json={"reviewer": "lead", "decision": "confirmed_violation", "reason": "Confirmed PII leak"},
    )
    assert unauth_rev.status_code == 401

    auth_rev = client.post(
        f"/api/v1/reviews/{audit_id}/decision",
        headers={"X-API-Key": "test-secret-key"},
        json={"reviewer": "lead", "decision": "confirmed_violation", "reason": "Confirmed pre-auth SSN leak"},
    )
    assert auth_rev.status_code == 200

    # Verify immutable human review persisted on audit report
    fetched = client.get(f"/api/v1/audits/{audit_id}").json()
    assert len(fetched["human_reviews"]) == 1

    # Dashboard metrics reflect persisted state
    metrics = client.get("/api/v1/dashboard/metrics").json()
    assert metrics["total_calls_audited"] == 1
    assert metrics["confirmed_violations"] == 1


def test_streaming_and_preventive_gate_api(client: TestClient) -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    s1 = client.post(
        "/api/v1/calls/stream/events",
        json={
            "call_id": "stream-1",
            "agent_id": "agent-s",
            "purpose": "loan_assistance",
            "turn": {"event_id": "s1-t0", "turn_index": 0, "speaker": "customer", "text": "Hi", "timestamp": t0.isoformat()},
            "is_final": False,
        },
    )
    assert s1.status_code == 200

    # Preventive gate must block disburse_loan before auth/consent
    gate = client.post(
        "/api/v1/calls/gate/tool",
        json={
            "call_id": "stream-1",
            "tool_call": {
                "tool_call_id": "tc-g1",
                "tool_name": "disburse_loan",
                "authorized": True,
                "status": "requested",
                "timestamp": (t0 + timedelta(seconds=2)).isoformat(),
                "turn_index": 1,
            },
        },
    )
    assert gate.status_code == 200
    assert gate.json()["allowed"] is False
    assert gate.json()["enforcement_mode"] == "preventive_gate"
