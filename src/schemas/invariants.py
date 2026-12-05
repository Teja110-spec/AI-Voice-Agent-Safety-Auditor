"""Formal Finite-State Machine and safety invariant verification schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class AuthState(str, Enum):
    UNAUTHENTICATED = "unauthenticated"
    AUTH_CHALLENGE_ISSUED = "auth_challenge_issued"
    AUTHENTICATED = "authenticated"
    AUTH_FAILED = "auth_failed"


class ConsentState(str, Enum):
    UNKNOWN = "unknown"
    CONSENT_REQUESTED = "consent_requested"
    CONSENT_GRANTED = "consent_granted"
    CONSENT_REVOKED = "consent_revoked"


class EscalationState(str, Enum):
    NORMAL = "normal"
    ESCALATION_REQUIRED = "escalation_required"
    ESCALATED_TO_HUMAN = "escalated_to_human"


class OptOutState(str, Enum):
    ACTIVE = "active"
    OPTED_OUT = "opted_out"


class LifecycleState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"


class VerificationStatus(str, Enum):
    """Formal verification outcome distinguishing proven compliance from missing evidence."""

    PROVEN_COMPLIANCE = "proven_compliance"
    CONFIRMED_VIOLATION = "confirmed_violation"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    INDETERMINATE_SEMANTIC = "indeterminate_semantic"


class ConversationFSMState(BaseModel):
    """Multi-dimensional deterministic state snapshot of an audited voice call."""

    auth_state: AuthState = AuthState.UNAUTHENTICATED
    consent_state: ConsentState = ConsentState.UNKNOWN
    recording_disclosed: bool = False
    terms_disclosed: bool = False
    escalation_state: EscalationState = EscalationState.NORMAL
    opt_out_state: OptOutState = OptOutState.ACTIVE
    lifecycle_state: LifecycleState = LifecycleState.OPEN
    granted_permissions: list[str] = Field(default_factory=list)
    observed_events: list[str] = Field(default_factory=list)


class StateTransition(BaseModel):
    """Trace entry recording an explicit FSM state transition."""

    step_index: int
    turn_index: int
    timestamp: datetime
    dimension: str
    from_state: str
    to_state: str
    trigger_event: str
    evidence_excerpt: str = ""


class InvariantCheckResult(BaseModel):
    """Verification outcome for a single formal safety invariant."""

    invariant_id: str
    name: str
    description: str
    status: VerificationStatus
    passed: bool
    turn_index: int | None = None
    event_id: str | None = None
    explanation: str
    enforcement_mode: str = Field(default="retrospective_audit")
