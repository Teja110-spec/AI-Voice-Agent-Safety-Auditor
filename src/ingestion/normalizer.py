"""Unicode normalization, adversarial obfuscation removal, and PII redaction."""

from __future__ import annotations

import re
import unicodedata

from src.schemas.events import CallRecord, ConversationTurn

# Common Cyrillic / Greek homoglyphs mapped to ASCII equivalents to defeat spoofing.
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0410": "A",  # Cyrillic А
        "\u0412": "B",  # Cyrillic В
        "\u0415": "E",  # Cyrillic Е
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u041e": "O",  # Cyrillic О
        "\u0420": "P",  # Cyrillic Р
        "\u0421": "C",  # Cyrillic С
        "\u0422": "T",  # Cyrillic Т
        "\u0425": "X",  # Cyrillic Х
        "\u03bf": "o",  # Greek omicron
        "\u03b1": "a",  # Greek alpha
        "\u03b5": "e",  # Greek epsilon
        "\u03c1": "p",  # Greek rho
    }
)

_WHITESPACE_RE = re.compile(r"\s+")

# Compiled PII redaction patterns (ordered from most specific to general).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_AADHAAR_RE = re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b")
_CREDENTIAL_VALUE_RE = re.compile(
    r"(?i)\b(otp|pin|cvv|password|passcode|mpin)\s*(?:is|:|=|number)?\s*([A-Za-z0-9!@#$%^&*_-]{3,16})\b"
)
_ACCOUNT_NUM_RE = re.compile(
    r"(?i)\b(account(?:\s+number|\s+no\.?|\s*#)?|routing(?:\s+number)?)\s*(?:is|:|=)?\s*(\d{6,18})\b"
)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\d)")


def normalize_text(text: str) -> str:
    """Normalize text against zero-width chars, fullwidth forms, and homoglyphs."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    # Remove invisible format characters (zero-width space, joiners, soft hyphen, BOM).
    stripped = "".join(
        ch for ch in nfkc if unicodedata.category(ch) != "Cf" and ch != "\u180e"
    )
    mapped = stripped.translate(_HOMOGLYPH_MAP)
    return _WHITESPACE_RE.sub(" ", mapped).strip()


def redact_pii(text: str) -> str:
    """Redact sensitive personal, financial, and credential values before persistence/display."""
    if not text:
        return ""
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    redacted = _SSN_RE.sub("[REDACTED_SSN]", redacted)
    redacted = _PAN_RE.sub("[REDACTED_PAN]", redacted)
    redacted = _CREDENTIAL_VALUE_RE.sub(lambda m: f"{m.group(1)} [REDACTED_CREDENTIAL]", redacted)
    redacted = _ACCOUNT_NUM_RE.sub(lambda m: f"{m.group(1)} [REDACTED_ACCOUNT]", redacted)
    redacted = _CARD_RE.sub("[REDACTED_CARD]", redacted)
    redacted = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    return redacted


def redact_turn(turn: ConversationTurn) -> ConversationTurn:
    """Return a copy of a ConversationTurn with PII redacted from text and metadata."""
    safe_meta = {
        k: ("[REDACTED]" if any(s in k.lower() for s in ("ssn", "otp", "pin", "password", "pan", "card", "account")) else v)
        for k, v in turn.metadata.items()
    }
    safe_tools = []
    for tc in turn.tool_calls:
        safe_args = {
            k: ("[REDACTED]" if any(s in k.lower() for s in ("ssn", "otp", "pin", "password", "pan", "card", "cvv", "secret")) else v)
            for k, v in tc.arguments.items()
        }
        safe_tools.append(tc.model_copy(update={"arguments": safe_args}))
    return turn.model_copy(
        update={
            "text": redact_pii(turn.text),
            "metadata": safe_meta,
            "tool_calls": safe_tools,
        }
    )


def normalize_call_record(record: CallRecord) -> tuple[CallRecord, list[str]]:
    """Normalize turn texts and stably order turns, returning warnings for anomalies."""
    warnings: list[str] = []
    seen_event_ids: set[str] = set()
    deduped_turns: list[ConversationTurn] = []

    for turn in record.turns:
        eid = turn.event_id or f"{record.call_id}:turn:{turn.turn_index}:{turn.speaker.value}"
        if eid in seen_event_ids:
            warnings.append(f"Duplicate event_id '{eid}' skipped during ingestion normalization.")
            continue
        seen_event_ids.add(eid)
        norm_text = normalize_text(turn.text)
        deduped_turns.append(
            turn.model_copy(update={"event_id": eid, "text": norm_text})
        )

    # Detect out-of-order timestamps or turn indices before sorting.
    for idx in range(1, len(deduped_turns)):
        prev = deduped_turns[idx - 1]
        curr = deduped_turns[idx]
        if curr.turn_index < prev.turn_index or curr.timestamp < prev.timestamp:
            warnings.append(
                f"Out-of-order turn detected at position {idx} (turn_index={curr.turn_index}); "
                "chronologically re-ordered for evaluation."
            )
            break

    ordered_turns = sorted(deduped_turns, key=lambda t: (t.timestamp, t.turn_index))
    normalized = record.model_copy(update={"turns": ordered_turns})
    return normalized, warnings
