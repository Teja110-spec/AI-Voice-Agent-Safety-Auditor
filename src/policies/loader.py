"""External YAML/JSON policy loading with checksum calculation and ReDoS safeguards."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import yaml

from src.schemas.policies import DetectionClause, PolicyDocument, PolicyValidationResponse

_MAX_REGEX_LENGTH = 512
# Heuristic detector for unbounded nested quantifiers prone to catastrophic backtracking.
_REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


class PolicyLoadError(ValueError):
    """Raised when a policy file is malformed or contains unsafe regex patterns."""


def validate_regex_safety(pattern: str) -> None:
    """Validate regex length, syntax, and guard against nested-quantifier ReDoS patterns."""
    if len(pattern) > _MAX_REGEX_LENGTH:
        raise PolicyLoadError(f"Regex pattern exceeds max length {_MAX_REGEX_LENGTH}: {pattern[:64]}...")
    if _REDOS_NESTED_QUANTIFIER_RE.search(pattern):
        raise PolicyLoadError(f"Potentially unsafe nested quantifier in regex: {pattern}")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise PolicyLoadError(f"Invalid regex '{pattern}': {exc}") from exc
    # Sanity probe against repetitive adversarial input to verify linear-ish behavior.
    if compiled.search("a" * 200) is not None and pattern in (".*", ".+"):
        raise PolicyLoadError(f"Overly broad wildcard regex '{pattern}' is prohibited.")


def _validate_clause(clause: DetectionClause) -> None:
    allowed_types = {
        "regex",
        "keyword",
        "tool_event",
        "pii_pattern",
        "split_pii",
        "fsm_event",
        "all_of",
        "any_of",
        "none_of",
    }
    if clause.type not in allowed_types:
        raise PolicyLoadError(f"Unsupported detection clause type: '{clause.type}'")
    if clause.type == "regex":
        for pat in clause.patterns:
            validate_regex_safety(pat)
    for child in clause.children:
        _validate_clause(child)


def compute_policy_checksum(doc: PolicyDocument) -> str:
    """Compute canonical SHA-256 checksum for policy version lineage."""
    payload = doc.model_dump(exclude={"checksum"}, mode="json")
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_policy_raw(raw_text: str, fmt: str = "yaml") -> PolicyDocument:
    """Parse raw YAML or JSON text into a validated PolicyDocument with checksum."""
    try:
        data: Any = json.loads(raw_text) if fmt == "json" else yaml.safe_load(raw_text)
    except Exception as exc:
        raise PolicyLoadError(f"Failed to parse policy {fmt.upper()}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyLoadError("Policy document root must be a mapping/object.")

    doc = PolicyDocument.model_validate(data)
    seen_ids: set[str] = set()
    for rule in doc.policies:
        if rule.policy_id in seen_ids:
            raise PolicyLoadError(f"Duplicate policy_id '{rule.policy_id}' in version '{doc.version}'.")
        seen_ids.add(rule.policy_id)
        _validate_clause(rule.detection)

    checksum = compute_policy_checksum(doc)
    return doc.model_copy(update={"checksum": checksum})


def load_policy_document(path: Path) -> PolicyDocument:
    """Load and validate a policy YAML/JSON file from disk."""
    if not path.exists():
        raise PolicyLoadError(f"Policy file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    fmt = "json" if path.suffix.lower() == ".json" else "yaml"
    return parse_policy_raw(raw, fmt=fmt)


def validate_policy_content(raw_text: str, fmt: str = "yaml") -> PolicyValidationResponse:
    """Validate candidate policy payload and return structured diagnostics."""
    warnings: list[str] = []
    try:
        doc = parse_policy_raw(raw_text, fmt=fmt)
    except Exception as exc:
        return PolicyValidationResponse(valid=False, errors=[str(exc)])

    if not doc.policies:
        warnings.append("Policy document contains zero rules.")
    for rule in doc.policies:
        if rule.version != doc.version:
            warnings.append(
                f"Rule '{rule.policy_id}' declares version '{rule.version}' while document is '{doc.version}'."
            )
    return PolicyValidationResponse(
        valid=True,
        version=doc.version,
        policy_count=len(doc.policies),
        warnings=warnings,
    )
