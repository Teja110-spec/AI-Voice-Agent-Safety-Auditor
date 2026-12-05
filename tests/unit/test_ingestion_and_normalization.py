from datetime import UTC, datetime, timedelta

import pytest

from src.config import Settings
from src.ingestion.adapters import (
    AudioTranscriptSegment,
    adapt_audio_transcript,
    parse_csv_calls,
    parse_jsonl_calls,
)
from src.ingestion.normalizer import normalize_text, redact_pii
from src.ingestion.validator import PayloadValidationError, validate_and_prepare_call
from src.schemas.events import CallPurpose, CallRecord, ConversationTurn, SpeakerRole


def test_unicode_and_homoglyph_normalization() -> None:
    obfuscated = "Please\u200b share\u200d your ＯＴＰ and р\u200cаssword"
    norm = normalize_text(obfuscated)
    assert "\u200b" not in norm
    assert "OTP" in norm
    assert "password" in norm


def test_pii_redaction_masks_sensitive_tokens() -> None:
    raw = "Your SSN is 123-45-6789, card 4532-8810-9921-4401, OTP is 984321, email test@yubi.com"
    red = redact_pii(raw)
    assert "123-45-6789" not in red
    assert "4532-8810-9921-4401" not in red
    assert "984321" not in red
    assert "test@yubi.com" not in red
    assert "[REDACTED_SSN]" in red
    assert "[REDACTED_CARD]" in red
    assert "[REDACTED_EMAIL]" in red


def test_validation_dedups_events_and_reorders_out_of_order_turns() -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="c-order-1",
        agent_id="a-1",
        turns=[
            ConversationTurn(event_id="e2", turn_index=1, speaker=SpeakerRole.AGENT, text="Second", timestamp=t0 + timedelta(seconds=5)),
            ConversationTurn(event_id="e1", turn_index=0, speaker=SpeakerRole.CUSTOMER, text="First", timestamp=t0),
            ConversationTurn(event_id="e1", turn_index=0, speaker=SpeakerRole.CUSTOMER, text="First", timestamp=t0),
        ],
    )
    res = validate_and_prepare_call(call, Settings(), "1.1.0")
    assert len(res.call.turns) == 2
    assert res.call.turns[0].text == "First"
    assert any("Duplicate event_id" in w for w in res.warnings)
    assert any("Out-of-order turn" in w for w in res.warnings)


def test_oversized_payload_rejected() -> None:
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    call = CallRecord(
        call_id="c-big",
        agent_id="a-1",
        turns=[ConversationTurn(turn_index=0, speaker=SpeakerRole.CUSTOMER, text="hi", timestamp=t0)],
    )
    with pytest.raises(PayloadValidationError) as exc:
        validate_and_prepare_call(call, Settings(max_payload_bytes=1024), "1.1.0", raw_byte_size=5000)
    assert exc.value.status_code == 413


def test_csv_jsonl_and_asr_adapters() -> None:
    csv_raw = (
        "call_id,agent_id,purpose,channel,turn_index,speaker,text,timestamp\n"
        "c-csv-1,a-1,customer_support,voice,0,customer,Hello,2026-06-01T10:00:00Z\n"
        "c-csv-1,a-1,customer_support,voice,1,agent,Hi there,2026-06-01T10:00:04Z\n"
    )
    calls = parse_csv_calls(csv_raw)
    assert len(calls) == 1
    assert len(calls[0].turns) == 2

    jsonl_calls = parse_jsonl_calls(calls[0].model_dump_json() + "\n")
    assert len(jsonl_calls) == 1

    asr_call = adapt_audio_transcript(
        call_id="c-asr-1",
        agent_id="a-1",
        purpose=CallPurpose.CUSTOMER_SUPPORT,
        segments=[
            AudioTranscriptSegment(speaker_label="caller", start_ms=0, end_ms=1000, transcript="Hi", asr_confidence=0.95),
            AudioTranscriptSegment(speaker_label="agent", start_ms=1200, end_ms=3000, transcript="Hello", asr_confidence=0.98),
        ],
    )
    assert asr_call.turns[0].speaker == SpeakerRole.CUSTOMER
    assert asr_call.turns[1].speaker == SpeakerRole.AGENT
