"""Human-readable Markdown and JSON audit report exporter."""

from __future__ import annotations

from src.schemas.audit import AuditReport


def export_report_markdown(report: AuditReport) -> str:
    """Render an AuditReport into a structured, redacted Markdown compliance dossier."""
    lines: list[str] = [
        f"# Voice Agent Safety Audit Report: `{report.audit_id}`",
        "",
        f"- **Call ID**: `{report.call_id}`",
        f"- **Agent ID**: `{report.agent_id}`",
        f"- **Policy Version**: `{report.policy_version}` (checksum `{report.policy_checksum[:12]}`)",
        f"- **Purpose / Channel**: `{report.purpose}` / `{report.channel}`",
        f"- **Compliance Status**: `{report.compliance_status.value}`",
        f"- **Overall Severity**: `{report.overall_severity.value}`",
        f"- **Verification Status**: `{report.verification_status.value}`",
        f"- **Requires Human Review**: `{report.requires_human_review}`",
        f"- **Processing Latency**: `{report.processing_latency_ms} ms`",
        f"- **Semantic AI**: `{report.semantic_summary.status}` ({report.semantic_summary.notes})",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("_No policy or invariant violations detected._")
    else:
        for f in report.findings:
            lines.extend(
                [
                    f"### [{f.severity.value.upper()}] {f.policy_id} — {f.policy_name}",
                    f"- **Invariant**: `{f.invariant_id or 'N/A'}`",
                    f"- **Turn / Event**: `turn={f.turn_index}`, `event={f.event_id}`",
                    f"- **Method / Status**: `{f.detection_method.value}` / `{f.verification_status.value}` (`{f.enforcement_mode}`)",
                    f"- **Redacted Evidence**: `{f.redacted_evidence}`",
                    f"- **Explanation**: {f.explanation}",
                    f"- **Recommended Action**: {f.recommended_action}",
                    "",
                ]
            )

    lines.extend(["## Safety Invariant Verification", "", "| Invariant | Name | Status | Passed | Explanation |", "|---|---|---|---|---|"])
    for inv in report.invariant_results:
        lines.append(
            f"| `{inv.invariant_id}` | {inv.name} | `{inv.status.value}` | `{inv.passed}` | {inv.explanation} |"
        )

    lines.extend(["", "## Redacted Conversation Transcript", ""])
    for t in report.redacted_turns:
        lines.append(f"- **[Turn {t.turn_index} | {t.speaker.value}]**: {t.text}")

    if report.human_reviews:
        lines.extend(["", "## Immutable Human Review History", ""])
        for hr in report.human_reviews:
            lines.append(f"- `{hr.created_at.isoformat()}` **{hr.reviewer}** → `{hr.decision}`: {hr.reason}")

    return "\n".join(lines)
