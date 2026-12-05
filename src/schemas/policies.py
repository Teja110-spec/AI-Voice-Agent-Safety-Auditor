"""Schemas for externally configurable, versioned safety policies."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Standardized audit finding severity tiers."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFORMATIONAL: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]


class ApplicabilityCondition(BaseModel):
    """Conditions determining when a policy rule applies to a call or turn."""

    purposes: list[str] = Field(default_factory=list)
    channels: list[str] = Field(default_factory=list)
    speakers: list[str] = Field(default_factory=list)


class TemporalCondition(BaseModel):
    """Temporal/stateful prerequisites and sequence constraints."""

    must_precede_events: list[str] = Field(default_factory=list)
    must_follow_events: list[str] = Field(default_factory=list)
    forbidden_after_events: list[str] = Field(default_factory=list)
    requires_auth_state: str | None = None
    requires_consent_state: str | None = None
    requires_disclosure: bool = False
    requires_escalation_before_close: bool = False
    cross_turn_window: int = Field(default=0, ge=0, le=50)


class DetectionClause(BaseModel):
    """Composable condition block for deterministic rule matching."""

    type: str = Field(
        description="One of: regex, keyword, tool_event, pii_pattern, split_pii, fsm_event, all_of, any_of, none_of"
    )
    patterns: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    tool_names: list[str] = Field(default_factory=list)
    require_unauthorized_tool: bool = False
    fsm_events: list[str] = Field(default_factory=list)
    negation_cues: list[str] = Field(default_factory=list)
    children: list[DetectionClause] = Field(default_factory=list)
    case_sensitive: bool = False
    min_matches: int = Field(default=1, ge=1)


class PolicyRuleDefinition(BaseModel):
    """Single configurable policy rule loaded from YAML/JSON."""

    policy_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=64)
    category: str = Field(default="safety", max_length=64)
    description: str
    severity: Severity
    enabled: bool = Field(default=True)
    applicability: ApplicabilityCondition = Field(default_factory=ApplicabilityCondition)
    detection: DetectionClause
    temporal: TemporalCondition = Field(default_factory=TemporalCondition)
    required_preceding_events: list[str] = Field(default_factory=list)
    remediation: str
    invariant_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    """Versioned policy bundle."""

    version: str = Field(min_length=1, max_length=64)
    effective_date: str
    description: str
    policies: list[PolicyRuleDefinition]
    checksum: str | None = None


class PolicyValidationResponse(BaseModel):
    """Validation result for a candidate policy definition."""

    valid: bool
    version: str | None = None
    policy_count: int = 0
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
