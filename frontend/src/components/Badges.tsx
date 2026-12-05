import type { ComplianceStatus, Severity, VerificationStatus } from "../types";

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const styles: Record<string, string> = {
    critical: "bg-rose-100 text-rose-800 border-rose-300",
    high: "bg-amber-100 text-amber-800 border-amber-300",
    medium: "bg-yellow-100 text-yellow-800 border-yellow-300",
    low: "bg-sky-100 text-sky-800 border-sky-300",
    informational: "bg-slate-100 text-slate-700 border-slate-300",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold uppercase border ${
        styles[severity] || styles.informational
      }`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: ComplianceStatus | string }) {
  const styles: Record<string, string> = {
    compliant: "bg-emerald-100 text-emerald-800 border-emerald-300",
    non_compliant: "bg-rose-100 text-rose-800 border-rose-300",
    needs_review: "bg-amber-100 text-amber-800 border-amber-300",
  };
  const labels: Record<string, string> = {
    compliant: "Compliant",
    non_compliant: "Violation",
    needs_review: "Needs Review",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        styles[status] || "bg-slate-100 text-slate-700 border-slate-300"
      }`}
    >
      {labels[status] || status}
    </span>
  );
}

export function VerificationBadge({ status }: { status: VerificationStatus | string }) {
  const styles: Record<string, string> = {
    proven_compliance: "bg-emerald-50 text-emerald-700 border-emerald-200",
    confirmed_violation: "bg-rose-50 text-rose-700 border-rose-200",
    insufficient_evidence: "bg-amber-50 text-amber-700 border-amber-200",
    indeterminate_semantic: "bg-purple-50 text-purple-700 border-purple-200",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono border ${
        styles[status] || "bg-slate-50 text-slate-700 border-slate-200"
      }`}
    >
      {status}
    </span>
  );
}
