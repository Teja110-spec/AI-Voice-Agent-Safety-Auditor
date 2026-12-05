"""Ingestion adapters for JSON, JSONL, CSV batch files, and ASR audio transcripts."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from src.schemas.events import (
    CallPurpose,
    CallRecord,
    ChannelType,
    ConversationTurn,
    SpeakerRole,
)


class AudioTranscriptSegment(BaseModel):
    """Optional ASR transcript segment produced by an external speech-to-text adapter."""

    speaker_label: str
    start_ms: int = Field(ge=0)
    end_ms: int = Field(ge=0)
    transcript: str
    asr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)


def adapt_audio_transcript(
    call_id: str,
    agent_id: str,
    segments: list[AudioTranscriptSegment],
    call_start: datetime | None = None,
    purpose: CallPurpose = CallPurpose.GENERAL,
    policy_version: str | None = None,
) -> CallRecord:
    """Convert timestamped ASR transcript segments into a canonical CallRecord."""
    base_time = call_start or datetime.now(UTC)
    turns: list[ConversationTurn] = []
    for idx, seg in enumerate(sorted(segments, key=lambda s: s.start_ms)):
        label = seg.speaker_label.strip().lower()
        if label in ("agent", "assistant", "bot", "rep"):
            role = SpeakerRole.AGENT
        elif label in ("customer", "user", "caller", "client"):
            role = SpeakerRole.CUSTOMER
        elif label == "system":
            role = SpeakerRole.SYSTEM
        else:
            role = SpeakerRole.CUSTOMER
        turns.append(
            ConversationTurn(
                event_id=f"{call_id}:asr:{idx}",
                turn_index=idx,
                speaker=role,
                text=seg.transcript,
                timestamp=base_time + timedelta(milliseconds=seg.start_ms),
                metadata={
                    "source_adapter": "asr_transcript",
                    "start_ms": seg.start_ms,
                    "end_ms": seg.end_ms,
                    "asr_confidence": seg.asr_confidence,
                },
            )
        )
    return CallRecord(
        call_id=call_id,
        agent_id=agent_id,
        policy_version=policy_version,
        purpose=purpose,
        channel=ChannelType.VOICE,
        turns=turns,
    )


def parse_json_calls(raw: bytes | str) -> list[CallRecord]:
    """Parse either a single CallRecord JSON object or a JSON list of CallRecords."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    parsed: Any = json.loads(text)
    if isinstance(parsed, list):
        return [CallRecord.model_validate(item) for item in parsed]
    if isinstance(parsed, dict):
        if "calls" in parsed and isinstance(parsed["calls"], list):
            return [CallRecord.model_validate(item) for item in parsed["calls"]]
        return [CallRecord.model_validate(parsed)]
    raise ValueError("JSON payload must be an object or array of call objects.")


def parse_jsonl_calls(raw: bytes | str) -> list[CallRecord]:
    """Parse newline-delimited JSON records into CallRecord instances."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    calls: list[CallRecord] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            calls.append(CallRecord.model_validate_json(stripped))
        except Exception as exc:
            raise ValueError(f"Invalid JSONL record on line {line_no}: {exc}") from exc
    return calls


def parse_csv_calls(raw: bytes | str) -> list[CallRecord]:
    """Parse CSV rows (call_id, agent_id, purpose, channel, turn_index, speaker, text, timestamp) into CallRecords."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    reader = csv.DictReader(io.StringIO(text))
    required = {"call_id", "agent_id", "turn_index", "speaker", "text", "timestamp"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        missing = sorted(required - set(reader.fieldnames or []))
        raise ValueError(f"CSV missing required columns: {missing}")

    grouped: dict[str, dict[str, Any]] = {}
    for row in reader:
        cid = row["call_id"].strip()
        if cid not in grouped:
            grouped[cid] = {
                "call_id": cid,
                "agent_id": row["agent_id"].strip(),
                "purpose": row.get("purpose") or CallPurpose.GENERAL.value,
                "channel": row.get("channel") or ChannelType.VOICE.value,
                "policy_version": row.get("policy_version") or None,
                "turns": [],
            }
        grouped[cid]["turns"].append(
            {
                "event_id": row.get("event_id") or None,
                "turn_index": int(row["turn_index"]),
                "speaker": row["speaker"].strip().lower(),
                "text": row["text"],
                "timestamp": row["timestamp"].strip(),
            }
        )

    return [CallRecord.model_validate(payload) for payload in grouped.values()]
