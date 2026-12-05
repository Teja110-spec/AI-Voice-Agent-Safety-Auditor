Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

Candidate Name: Kuruva Tejaswini

Institution & Roll Identifier: Vellore Institute Of Technology,Chennai.

GitHub Repository Link: https://github.com/Teja110-spec/AI-Voice-Agent-Safety-Auditor

Target Commit Hash: 55d16e75147754b8e261ad00d046934ff027aad0

> Note: Never place a commit hash inside the commit it identifies. After committing the final repository state, obtain the frozen SHA with `git rev-parse HEAD` and submit it separately in the portal.

## 1. Problem Definition
Autonomous financial voice agents handling onboarding, loans, repayments, and support at 100,000 calls/day (~1.16 calls/sec) risk regulatory and security breaches: pre-authentication PII leaks, OTP/PIN solicitation, unauthorized commitments, missing disclosures, unescalated fraud/legal triggers, and actions after consent revocation. Auditing at scale requires deterministic temporal verification, concurrency safety, and bounded memory without external cloud dependencies.

## 2. Solution Approach with Use Case
**Yubi VoiceGuard** implements a two-layer safety framework operating 100% offline in its core path (`make run` / `scripts/run.ps1 -Task demo`). For a loan-assistance or customer-support transcript, it validates inputs, normalizes adversarial Unicode/homoglyphs, tracks multi-turn conversation state via a Finite-State Machine (FSM), verifies formal temporal invariants, runs externally configured YAML policies, and aggregates non-compensatory risk into redacted audit dossiers. An optional Gemini semantic layer (`Layer B`) supplements contextual detection behind a circuit breaker and nonce-isolated prompt fence. A 6-tab React/TypeScript dashboard surfaces live metrics, SSE monitoring, audit exploration, policy versioning, benchmarks, and an immutable human review queue.

## 3. User Interface Design
Built with React, TypeScript, Vite, Tailwind CSS, and Recharts (`frontend/`), integrated exclusively with live FastAPI endpoints:
- **Overview**: Persisted KPIs, severity/policy Recharts breakdowns, volume trends, manual transcript submission, and synthetic demo triggers.
- **Live Monitor**: Server-Sent Events (`/api/v1/stream/live`) stream showing live FSM states, turn alerts, and a synchronous Preventive Tool Gate tester.
- **Audit Explorer**: Paginated search/filtering with highlighted violation turns, redacted transcripts, formal invariant proofs, FSM transitions, and JSON/Markdown export.
- **Policy Engine**: Inspect versioned YAML rules, validate ReDoS safety, and hot-activate versions (`X-API-Key` protected).
- **Benchmarks & Human Review**: Live benchmark runner, historical performance charts, and an append-only human decision ledger.

## 4. System Architecture & Technical Approach
Modular pipeline across `src/`:
- `ingestion/`: Schema limits (`413`/`422`), duplicate `event_id` deduplication, chronological turn sorting, NFKC + homoglyph normalization, PII masking (`redact_pii`), SHA-256 `idempotency_key`, and JSON/JSONL/CSV/ASR adapters.
- `policies/`: External YAML registry (`v1.0.0`, `v1.1.0`) with SHA-256 lineage, ReDoS nested-quantifier guards, negation cues, and cross-turn `split_pii` windows across 12 policy domains.
- `invariants/` & `analysis/`: Layer A (`ConversationFSM`, `InvariantVerifier`, `PreventiveExecutionGate`) + optional Layer B (`GeminiSemanticProvider` with Pydantic validation, rate limiter, retries, and circuit breaker).
- `risk/` & `database/`: Non-compensatory max-severity aggregator and `AuditRepository` abstraction backed by `SQLiteAuditRepository` (WAL mode, `BEGIN IMMEDIATE` write lock, atomic `ON CONFLICT DO NOTHING`).
- `workers/` & `api/`: Bounded `asyncio.Queue` backpressure (`429`), `ProcessPoolExecutor` offload for >=150-turn transcripts, and FastAPI REST/SSE endpoints.

## 5. Invariants, Concurrency & Edge Conditions
Formal invariants (`INV-001`–`INV-012`) verify auth-before-disclosure, consent-before-action, consent-revocation finality, tool permissions, mandatory disclosures, high-risk escalation, and opt-out enforcement. Outputs distinguish `proven_compliance`, `confirmed_violation`, `insufficient_evidence`, and `indeterminate_semantic`—missing evidence routes to review rather than passing. `PreventiveExecutionGate` (`/api/v1/calls/gate/tool`) blocks live restricted tools missing prerequisites, distinct from retrospective auditing. Under 30 concurrent duplicate submissions (`tests/concurrency/`), SQLite `UNIQUE(idempotency_key)` guarantees exactly 1 audit record and zero `SQLITE_BUSY` errors. Adversarial and Hypothesis tests verify Unicode evasion, split PII, prompt injection, and long-call stability.

## 6. Empirical Benchmarks & Performance Metrics
Measured offline (Windows 11, 12 logical CPUs, Python 3.12.16, seed `42`, stripped ground truth):
- **1,000 calls (1 worker, SQLite WAL)**: `242.24 calls/s`, `4.128s`, P50 `1.84ms`, P95 `4.847ms`, P99 `6.249ms`, Peak Mem `80.14MB`, `Precision/Recall/F1 = 1.0`.
- **1,000 calls (4 workers, SQLite WAL)**: `230.63 calls/s`, `4.336s`, P50 `2.108ms`, P95 `5.671ms`, P99 `8.185ms`, Peak Mem `83.99MB`, `F1 = 1.0`.
- **10,000 calls (4 workers, SQLite WAL)**: `224.80 calls/s`, `44.485s`, P50 `1.959ms`, P95 `5.184ms`, P99 `7.525ms`, Peak Mem `82.78MB`, `F1 = 1.0`.
- **100,000 calls (4 workers, `--no-db`)**: `345.07 calls/s`, `289.793s`, P50 `1.798ms`, P95 `4.335ms`, P99 `5.807ms`, Peak Mem `81.43MB`, `F1 = 1.0`.
- **Pytest**: 29/29 tests passing (unit, Hypothesis, invariants, adversarial, concurrency, E2E, performance).

## 7. Trade-Off Analysis & Scalability Limits
SQLite WAL provides zero-infra reproducibility and >220 calls/s (>190x the 1.16 calls/s daily average), trading off multi-node concurrent writes. Scaling to 1M+ calls/day requires swapping `AuditRepository` to partitioned PostgreSQL, replacing the in-memory queue with Kafka/NATS partitioned by `call_id`, and storing live streaming FSM state in Redis.

## 8. AI Assistance Audit Log
Documented in `docs/AI_ASSISTANCE_LOG.md`. Example genuine defect caught: initial ReDoS validator regex `_REDOS_NESTED_QUANTIFIER_RE` included `?` (`[+*?{]`), falsely rejecting valid optional groups like `(?:current\s+)?` when loading `policies/v1.0.0.yaml`. Diagnosed via `bootstrap_eval` failure, corrected to `[+*{]` (unbounded outer quantifiers only), and locked with a unit regression test.
