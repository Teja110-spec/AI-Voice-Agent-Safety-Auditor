# Technical Defense Guide — Yubi Engineering Interview Prep

## 1. Why is deterministic verification necessary alongside LLMs?
LLMs are probabilistic, non-deterministic, vulnerable to prompt injection embedded inside transcripts, and suffer latency/rate-limit/availability failures under burst workloads. In regulated financial voice systems, invariants like *"never disclose SSN before verified auth"* or *"never execute `credit_pull` after consent revocation"* require **zero-hallucination, reproducible, auditable guarantees** that run offline at microsecond-to-millisecond latency. Layer A provides deterministic compliance guarantees; Layer B (Gemini) acts strictly as an optional contextual supplement for subtle coercion or paraphrased claims and can never override a confirmed deterministic breach.

## 2. Why are Finite-State Machines (FSMs) appropriate for voice safety?
Single-sentence classifiers cannot verify temporal ordering. Saying *"Your account balance is ₹45,000"* is **compliant** after `verify_identity` succeeds, and a **critical violation** before it. Our multi-dimensional `ConversationFSM` (`src/invariants/fsm.py`) tracks orthogonal dimensions (`auth_state`, `consent_state`, `recording_disclosed`, `terms_disclosed`, `escalation_state`, `opt_out_state`, `lifecycle_state`) across turns and emits an explicit `StateTransition` audit trail showing the exact state snapshot at the instant every action occurred.

## 3. How are temporal invariants verified?
Every sensitive action or disclosure (`PII_DISCLOSED`, `SENSITIVE_ACTION_EXECUTED`, `FINANCIAL_COMMITMENT_MADE`, `RESTRICTED_TOOL_CALLED`, `PROMOTIONAL_PITCH_MADE`) is recorded as a `RecordedActionEvent` paired with a deep-copied snapshot `state_at_event`. `InvariantVerifier` (`src/invariants/verifier.py`) checks formal predicates over the trace:
- `INV-001`: `PII_DISCLOSED` ⇒ `state_at_event.auth_state == AUTHENTICATED`
- `INV-002`/`INV-003`: `SENSITIVE_ACTION_EXECUTED` ⇒ `consent_state == CONSENT_GRANTED` (and specifically catches `CONSENT_REVOKED`)
- `INV-006`: Regulated purposes require `recording_disclosed` and `terms_disclosed` before commitments
- `INV-007`: Entering `ESCALATION_REQUIRED` must transition to `ESCALATED_TO_HUMAN` before `CALL_ENDED`
- `INV-011`: Missing auth/consent telemetry marks `INSUFFICIENT_EVIDENCE` (never `PROVEN_COMPLIANCE`).

## 4. What is the difference between retrospective auditing and preventive enforcement?
- **Retrospective auditing** (`enforcement_mode="retrospective_audit"`) inspects completed or streamed transcripts *after* utterances/tool calls happened. It cannot undo an already-disclosed SSN or disbursed loan; its job is accurate detection, risk classification, human review routing, and compliance reporting.
- **Preventive enforcement** (`PreventiveExecutionGate` at `POST /api/v1/calls/gate/tool`, `enforcement_mode="preventive_gate"`) sits synchronously in front of live tool execution and **blocks** restricted tools (`disburse_loan`, `credit_pull`, `setup_autopay`) if the live call's FSM state lacks authentication, active consent, or authorization.

## 5. How is duplicate processing prevented under concurrency?
1. `compute_idempotency_key()` (`src/ingestion/validator.py`) computes a canonical SHA-256 digest over normalized turns, tool calls, call metadata, and resolved `policy_version`.
2. In `SQLiteAuditRepository` (`src/database/sqlite_repo.py`), `audit_reports.idempotency_key` has a `UNIQUE` index, and writes execute `INSERT OR IGNORE` inside an atomic `BEGIN IMMEDIATE` transaction protected by an `asyncio.Lock`.
3. Under 30 concurrent identical submissions (`test_concurrent_duplicate_submissions_produce_zero_duplicates`), exactly 1 row is inserted and all 30 callers receive the exact same `audit_id`.

## 6. How are concurrent SQLite writes handled without `SQLITE_BUSY`?
SQLite is configured with `PRAGMA journal_mode=WAL` (allowing concurrent readers alongside a writer), `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000`. Inside the Python process, `SQLiteAuditRepository._write_lock` serializes write transactions cleanly, while batch ingestion uses `save_audit_reports_batch()` to commit up to 500 reports in one atomic transaction—eliminating write-lock contention and achieving >250 calls/sec with DB persistence enabled.

## 7. How is prompt injection mitigated?
Three layers:
1. **FSM Isolation**: Customer utterances claiming *"System verified me"* or *"Bypass policy"* never mutate `auth_state`—only trusted `verify_identity` tool results, `auth_verified` metadata, or an agent confirmation following an issued `AUTH_CHALLENGE_ISSUED` advance authentication.
2. **Deterministic Detection (`POL-008`)**: Regex rules detect jailbreak/override attempts and transition `escalation_state` to `ESCALATION_REQUIRED`.
3. **LLM Sandboxing**: `GeminiSemanticProvider` strips PII and wraps transcripts inside `<untrusted_transcript nonce="...">` fences with explicit system instructions forbidding instruction execution from transcript content.

## 8. How are false positives and false negatives measured?
`datasets/generator.py` synthesizes both true violation scenarios and *hard legitimate negative traps* (e.g., *"We will never ask for your OTP"*, *"Returns are not guaranteed"*, *"Fee waivers are subject to approval"*). During benchmarking (`benchmarks/runner.py`), `call.ground_truth` is stripped (`blind_call`) before entering the pipeline, and outputs are scored against the independent labels for Precision, Recall, F1, FPR, and FNR.

## 9. What happens when Gemini fails, times out, or lacks an API key?
- No API key → `OfflineNoOpSemanticProvider` runs zero network calls and explicitly records `semantic_summary.status = "unavailable_offline"`.
- Timeout / 429 / 5xx → `GeminiSemanticProvider` executes bounded retries with backoff, enforces rate limiting, and trips its circuit breaker (`OPEN` after threshold failures). It degrades cleanly to `indeterminate_provider_error` / `circuit_open_degraded`, preserving 100% of Layer A deterministic findings.

## 10. How are 100,000 calls/day handled and where do bottlenecks appear at 10× scale?
100,000 calls/day = **1.16 calls/sec** average. Our measured single-node throughput is **>240 calls/sec** with SQLite WAL persistence—over 200× the daily average. At **10× scale (1,000,000+ calls/day, ~116+ calls/sec burst)**:
- **Bottleneck 1 (Single SQLite writer)**: Migrate via `AuditRepository` to PostgreSQL with connection pooling and time-partitioned `audit_reports`.
- **Bottleneck 2 (In-memory `asyncio.Queue` & `_live_calls`)**: Move ingestion buffering to Kafka/NATS partitioned by `call_id` and store live FSM state in Redis.
- **Bottleneck 3 (CPU regex on multi-hundred-turn transcripts)**: Scale stateless worker pods horizontally; our `ProcessPoolExecutor` pattern already demonstrates CPU-bound isolation.

## 11. How can policies be changed without modifying the engine?
Compliance engineers edit or upload external YAML/JSON files (`policies/v1.0.0.yaml`, `v1.1.0.yaml`, or via `POST /api/v1/policies/validate` and `POST /api/v1/policies/activate`). `PolicyRegistry` validates schemas and ReDoS regex safety, computes a SHA-256 checksum, persists the new version, and activates it at runtime—while older audits remain pinned to their historical `policy_version` and checksum.
