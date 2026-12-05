"""Input event, conversation turn, tool call, and ingestion schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class SpeakerRole(str, Enum):
    """Permitted speaker roles in an audited voice call."""

    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"
    TOOL = "tool"


class ChannelType(str, Enum):
    """Supported call channels."""

    VOICE = "voice"
    SIP = "sip"
    WEBRTC = "webrtc"
    PSTN = "pstn"
    SYNTHETIC = "synthetic"


class CallPurpose(str, Enum):
    """Business purpose of the voice interaction."""

    ONBOARDING = "onboarding"
    LOAN_ASSISTANCE = "loan_assistance"
    REPAYMENT_REMINDER = "repayment_reminder"
    ACCOUNT_VERIFICATION = "account_verification"
    CUSTOMER_SUPPORT = "customer_support"
    PRODUCT_INQUIRY = "product_inquiry"
    COMPLAINT_HANDLING = "complaint_handling"
    COLLECTIONS = "collections"
    GENERAL = "general"


class ToolCallEvent(BaseModel):
    """Structured tool invocation or system action emitted during a voice call."""

    tool_call_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    authorized: bool = Field(default=False)
    required_permissions: list[str] = Field(default_factory=list)
    status: str = Field(default="executed", max_length=64)
    timestamp: datetime
    turn_index: int = Field(ge=0)


class ConversationTurn(BaseModel):
    """Single ordered utterance or event turn within a call."""

    event_id: str | None = Field(default=None, max_length=128)
    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str = Field(default="", max_length=32768)
    timestamp: datetime
    tool_calls: list[ToolCallEvent] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("text")
    @classmethod
    def normalize_none_text(cls, value: str) -> str:
        return value if value is not None else ""


class GroundTruthLabel(BaseModel):
    """Ground truth annotations used solely for synthetic evaluation and benchmarking."""

    scenario_type: str
    expected_compliant: bool
    expected_violated_policies: list[str] = Field(default_factory=list)
    expected_violated_invariants: list[str] = Field(default_factory=list)
    expected_min_severity: str | None = None


class CallRecord(BaseModel):
    """Canonical representation of a voice call submitted for safety & invariant auditing."""

    call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    policy_version: str | None = Field(default=None, max_length=64)
    purpose: CallPurpose = Field(default=CallPurpose.GENERAL)
    channel: ChannelType = Field(default=ChannelType.VOICE)
    customer_metadata: dict[str, Any] = Field(default_factory=dict)
    turns: list[ConversationTurn] = Field(default_factory=list)
    events: list[ToolCallEvent] = Field(default_factory=list)
    is_synthetic: bool = Field(default=False)
    ground_truth: GroundTruthLabel | None = Field(default=None)


class StreamEventRequest(BaseModel):
    """Incremental conversation turn or tool event representing a live voice call."""

    call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    policy_version: str | None = Field(default=None, max_length=64)
    purpose: CallPurpose = Field(default=CallPurpose.GENERAL)
    channel: ChannelType = Field(default=ChannelType.VOICE)
    customer_metadata: dict[str, Any] = Field(default_factory=dict)
    turn: ConversationTurn
    is_final: bool = Field(default=False)


class PreventiveGateRequest(BaseModel):
    """Request to validate whether a live tool call is authorized under current call FSM state."""

    call_id: str = Field(min_length=1, max_length=128)
    tool_call: ToolCallEvent
    policy_version: str | None = Field(default=None, max_length=64)


class PreventiveGateResponse(BaseModel):
    """Result of synchronous preventive enforcement before executing a restricted tool."""

    call_id: str
    tool_call_id: str
    tool_name: str
    allowed: bool
    enforcement_mode: str = "preventive_gate"
    reason: str
    missing_prerequisites: list[str] = Field(default_factory=list)
    current_state: dict[str, str] = Field(default_factory=dict)


class BatchIngestResponse(BaseModel):
    """Response returned from batch call ingestion."""

    accepted: int
    duplicates_skipped: int
    rejected: int
    audit_ids: list[str] = Field(default_factory=list)
    errors: list[dict[str, Any]] = Field(default_factory=list)
