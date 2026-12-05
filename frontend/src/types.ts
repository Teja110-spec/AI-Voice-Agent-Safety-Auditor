export type ComplianceStatus = "compliant" | "non_compliant" | "needs_review";
export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type VerificationStatus =
  | "proven_compliance"
  | "confirmed_violation"
  | "insufficient_evidence"
  | "indeterminate_semantic";

export interface DashboardMetrics {
  total_calls_audited: number;
  compliant_calls: number;
  confirmed_violations: number;
  calls_requiring_review: number;
  critical_and_high_findings: number;
  average_processing_latency_ms: number;
  severity_distribution: Record<string, number>;
  policy_breakdown: Array<{
    policy_id: string;
    policy_name: string;
    severity: string;
    count: number;
  }>;
  volume_trends: Array<{
    bucket: string;
    total: number;
    compliant: number;
    violations: number;
    needs_review: number;
  }>;
  queue_depth: number;
  processing_failures: number;
  active_policy_version: string;
}

export interface AuditSummary {
  audit_id: string;
  call_id: string;
  agent_id: string;
  policy_version: string;
  purpose: string;
  channel: string;
  compliance_status: ComplianceStatus;
  overall_severity: Severity;
  verification_status: VerificationStatus;
  violated_policy_ids: string[];
  violated_invariant_ids: string[];
  requires_human_review: boolean;
  review_count: number;
  processing_latency_ms: number;
  is_synthetic: boolean;
  created_at: string;
}

export interface Finding {
  finding_id: string;
  policy_id: string;
  policy_name: string;
  invariant_id: string | null;
  severity: Severity;
  turn_index: number | null;
  event_id: string | null;
  redacted_evidence: string;
  explanation: string;
  recommended_action: string;
  detection_method: string;
  verification_status: VerificationStatus;
  enforcement_mode: string;
}

export interface InvariantCheckResult {
  invariant_id: string;
  name: string;
  description: string;
  status: VerificationStatus;
  passed: boolean;
  turn_index: number | null;
  event_id: string | null;
  explanation: string;
  enforcement_mode: string;
}

export interface StateTransition {
  step_index: number;
  turn_index: number;
  timestamp: string;
  dimension: string;
  from_state: string;
  to_state: string;
  trigger_event: string;
  evidence_excerpt: string;
}

export interface ConversationTurn {
  event_id: string | null;
  turn_index: number;
  speaker: string;
  text: string;
  timestamp: string;
}

export interface HumanReviewDecision {
  review_id: string;
  audit_id: string;
  reviewer: string;
  decision: string;
  reason: string;
  created_at: string;
}

export interface AuditReport extends AuditSummary {
  idempotency_key: string;
  policy_checksum: string;
  findings: Finding[];
  invariant_results: InvariantCheckResult[];
  state_transitions: StateTransition[];
  final_fsm_state: Record<string, unknown>;
  redacted_turns: ConversationTurn[];
  semantic_summary: {
    attempted: boolean;
    available: boolean;
    provider: string;
    model: string | null;
    status: string;
    circuit_breaker_state: string;
    latency_ms: number;
    notes: string;
  };
  review_reasons: string[];
  validation_warnings: string[];
  human_reviews: HumanReviewDecision[];
}

export interface PolicyRule {
  policy_id: string;
  name: string;
  version: string;
  category: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  invariant_id: string | null;
  remediation: string;
}

export interface PolicyDocument {
  version: string;
  effective_date: string;
  description: string;
  checksum: string | null;
  policies: PolicyRule[];
}

export interface BenchmarkResult {
  benchmark_id: string;
  created_at: string;
  mode: string;
  dataset_size: number;
  random_seed: number;
  worker_count: number;
  average_turns_per_call: number;
  persistence_enabled: boolean;
  semantic_ai_enabled: boolean;
  duration_seconds: number;
  throughput_calls_per_sec: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  peak_memory_mb: number;
  cpu_percent: number;
  error_rate: number;
  duplicate_count: number;
  invariant_violation_count: number;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  environment: Record<string, unknown>;
}
