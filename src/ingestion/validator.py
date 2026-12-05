"""Input validation, size enforcement, anomaly detection, and idempotency hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from src.config import Settings
from src.ingestion.normalizer import normalize_call_record
from src.schemas.events import CallRecord


class PayloadValidationError(ValueError):
    """Raised when an incoming call payload violates structural or safety limits."""

    def __init__(self, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedCall:
    """Normalized call payload paired with its deterministic idempotency key and warnings."""

    call: CallRecord
    idempotency_key: str
    warnings: list[str]


def compute_idempotency_key(call: CallRecord, policy_version: str) -> str:
    """Compute a deterministic SHA-256 idempotency key over call content and policy version."""
    canonical_payload = {
        "call_id": call.call_id,
        "agent_id": call.agent_id,
        "policy_version": policy_version,
        "purpose": call.purpose.value,
        "channel": call.channel.value,
        "turns": [
            {
                "event_id": t.event_id,
                "turn_index": t.turn_index,
                "speaker": t.speaker.value,
                "text": t.text,
                "timestamp": t.timestamp.isoformat(),
                "tool_calls": [
                    {
                        "tool_call_id": tc.tool_call_id,
                        "tool_name": tc.tool_name,
                        "authorized": tc.authorized,
                        "status": tc.status,
                        "turn_index": tc.turn_index,
                    }
                    for tc in t.tool_calls
                ],
            }
            for t in call.turns
        ],
        "events": [
            {
                "tool_call_id": ev.tool_call_id,
                "tool_name": ev.tool_name,
                "authorized": ev.authorized,
                "status": ev.status,
                "turn_index": ev.turn_index,
            }
            for ev in call.events
        ],
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_and_prepare_call(
    record: CallRecord,
    settings: Settings,
    resolved_policy_version: str,
    raw_byte_size: int | None = None,
) -> ValidatedCall:
    """Validate limits and structural integrity, normalize text/order, and derive idempotency key."""
    if raw_byte_size is not None and raw_byte_size > settings.max_payload_bytes:
        raise PayloadValidationError(
            f"Payload exceeds maximum allowed size of {settings.max_payload_bytes} bytes.",
            status_code=413,
        )

    if len(record.turns) > settings.max_turns_per_call:
        raise PayloadValidationError(
            f"Call '{record.call_id}' has {len(record.turns)} turns, exceeding limit {settings.max_turns_per_call}.",
            status_code=422,
        )

    if not record.turns and not record.events:
        raise PayloadValidationError(
            f"Call '{record.call_id}' must contain at least one conversation turn or event.",
            status_code=422,
        )

    # Check tool-call turn references against bounds.
    max_turn_idx = max((t.turn_index for t in record.turns), default=0)
    warnings: list[str] = []
    for ev in record.events:
        if ev.turn_index > max_turn_idx + 1 and record.turns:
            warnings.append(
                f"Standalone event '{ev.tool_call_id}' references turn_index={ev.turn_index} beyond max turn {max_turn_idx}."
            )

    normalized_call, norm_warnings = normalize_call_record(record)
    warnings.extend(norm_warnings)

    # Also deduplicate top-level tool events by tool_call_id.
    seen_tool_ids: set[str] = set()
    deduped_events = []
    for ev in normalized_call.events:
        if ev.tool_call_id in seen_tool_ids:
            warnings.append(f"Duplicate tool_call_id '{ev.tool_call_id}' skipped.")
            continue
        seen_tool_ids.add(ev.tool_call_id)
        deduped_events.append(ev)

    if len(deduped_events) != len(normalized_call.events):
        normalized_call = normalized_call.model_copy(update={"events": deduped_events})

    idempotency_key = compute_idempotency_key(normalized_call, resolved_policy_version)
    return ValidatedCall(call=normalized_call, idempotency_key=idempotency_key, warnings=warnings)
