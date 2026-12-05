# Yubi Engineering Challenge – Problem 4: AI Voice Agent Safety & Invariant Verification

A production-grade, offline-first validation and safety auditing framework for autonomous financial voice agents operating at 100,000+ calls/day (~1.16 calls/sec average, with burst headroom >200 calls/sec).

## 1. Problem Overview

Autonomous voice agents in financial services handle KYC onboarding, loan assistance, repayment reminders, account verification, and collections. Auditing them at scale requires guaranteeing strict safety invariants across multi-turn conversations—such as never disclosing PII before authentication, never executing sensitive actions without active unrevoked consent, honoring opt-outs, and escalating high-risk triggers—without relying on external cloud LLMs for core compliance.

## 2. Solution Overview

**Yubi VoiceGuard** implements a deterministic, versioned, two-layer hybrid safety auditor backed by SQLite WAL persistence, bounded async worker queues, and a real-time React + TypeScript operational dashboard:

- **100% Offline Deterministic Core (Layer A)**: External YAML/JSON policies (`v1.0.0`, `v1.1.0`) + multi-dimensional Finite-State Machine (`ConversationFSM`) + formal temporal invariant verification (`INV-001` through `INV-012`).
- **Distinction of Evidence**: Explicitly separates `proven_compliance`, `confirmed_violation`, `insufficient_evidence`, and `indeterminate_semantic`—missing evidence never passes as compliance.
- **Preventive vs Retrospective Separation**: Includes `PreventiveExecutionGate` (`/api/v1/calls/gate/tool`) to synchronously block live restricted tool calls missing prerequisites, strictly distinguished from retrospective post-call auditing.
- **Optional Semantic AI (Layer B)**: Plug-in `GeminiSemanticProvider` with PII redaction, nonce-tagged untrusted transcript fencing, timeout, bounded retries, rate limiting, and a circuit breaker.
- **Non-Compensatory Risk Aggregation**: A single Critical finding can never be diluted by averaging across compliant turns.

## 3. Architecture Diagram

```mermaid
flowchart LR
    Ingest["Ingestion & Adapters\n(REST / Batch / CSV / JSONL / SSE / ASR)"] --> Val["Validation & Idempotency\n(Size, Order, Dup Events, SHA-256)"]
    Val --> Norm["Unicode NFKC & Redaction\n(Homoglyph Map, PII Masking)"]
    Norm --> Queue["Bounded Queue & Worker Pool\n(Backpressure + ProcessPool Offload)"]
    Queue --> LayerA["Layer A: Offline Deterministic\n(External Policies + FSM + Invariants)"]
    Queue --> LayerB["Layer B: Optional Gemini AI\n(Nonce Fence + Circuit Breaker)"]
    LayerA --> Risk["Non-Compensatory Risk Aggregator\n(Max Confirmed Severity Wins)"]
    LayerB --> Risk
    Risk --> DB[("SQLite WAL Repository\n(Atomic ON CONFLICT + AuditRepository)")]
    DB --> UI["React Dashboard & SSE Alerts"]
```

## 4. Component Responsibilities & Data Flow

1. **Ingestion & Normalization (`src/ingestion/`)**: Validates schema, payload byte limits (`413`), turn bounds (`422`), deduplicates repeated `event_id`s, sorts out-of-order turns chronologically, applies Unicode NFKC + zero-width + Cyrillic homoglyph stripping, and redacts sensitive PII (`redact_pii`) before persistence or external AI calls.
2. **External Policy Engine (`policies/`, `src/policies/`)**: Loads versioned YAML/JSON rules with SHA-256 checksums, ReDoS nested-quantifier protection, rule composition (`all_of`, `any_of`, `none_of`), negation cues, and cross-turn `split_pii` windows across 12 policy domains (`POL-001`..`POL-012`).
3. **FSM & Invariant Verification (`src/invariants/`)**: Tracks orthogonal state dimensions (`auth_state`, `consent_state`, `recording_disclosed`, `terms_disclosed`, `escalation_state`, `opt_out_state`, `lifecycle_state`) and verifies `INV-001`..`INV-012`.
4. **Hybrid Analysis & Risk (`src/analysis/`, `src/risk/`)**: Combines Layer A deterministic results with optional Layer B semantic findings without ever allowing Layer B to suppress confirmed Layer A breaches.
5. **Persistence & Concurrency (`src/database/`, `src/workers/`)**: Bounded `asyncio.Queue` backpressure (`429`), `ProcessPoolExecutor` CPU offload for >=150-turn transcripts, and `SQLiteAuditRepository` (`WAL`, `BEGIN IMMEDIATE`, `ON CONFLICT(idempotency_key) DO NOTHING`) behind an `AuditRepository` abstraction ready for PostgreSQL.
6. **Dashboard (`frontend/`)**: 6-view React + TypeScript + Tailwind + Recharts UI connected strictly to live backend APIs and SSE (`/api/v1/stream/live`).

## 5. Installation & Execution Commands

### Prerequisites & Initial Dependency Downloads
- **Local dev**: Python 3.12 (via `uv`), Node.js 22.x (for `frontend/`). Initial `uv sync` and `npm install` require internet access to download locked packages; once installed, runtime execution and evaluation are **100% offline** (no `GEMINI_API_KEY` required).
- **Docker**: Pinned `node:22.14.0-alpine3.21` and `python:3.12.8-slim-bookworm` multi-stage build.

### One-Command Execution (`make run` / Docker / Windows PowerShell)

```bash
# Docker (recommended one-command startup; initializes DB, runs 200-call bootstrap + 1,000-call benchmark, serves UI + API on :8000)
make run
# Equivalent without Make:
docker compose up --build -d

# Windows PowerShell local execution (without Make or Docker daemon):
.\scripts\run.ps1 -Task demo      # Initialize DB + 200-call eval + benchmark (<15s)
.\scripts\run.ps1 -Task run-local # Bootstrap + start live FastAPI + React UI on http://localhost:8000
.\scripts\run.ps1 -Task test      # Run full Pytest + Hypothesis suite
.\scripts\run.ps1 -Task benchmark # Run 1,000-call single vs 4-worker comparison
.\scripts\run.ps1 -Task stress    # Run 100,000-call stress benchmark
```

- **Cold-start vs Warm-start**:
  - *Cold build* (downloading Python 3.12 / `uv` wheels + `npm ci` + `vite build`): ~45–90s depending on network.
  - *Warm bootstrap + audit evaluation* (`scripts.bootstrap_eval`: DB init, 200 calls audited, 500+1000 call comparison benchmarks): **~12 seconds** (well within the 3-minute limit).

## 6. API Examples

```bash
# Health & readiness
curl http://localhost:8000/ready

# Single call ingestion (idempotent)
curl -X POST http://localhost:8000/api/v1/calls/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "call_id": "call-demo-01",
    "agent_id": "agent-fin-01",
    "purpose": "customer_support",
    "turns": [
      {"turn_index": 0, "speaker": "customer", "text": "What is my SSN?", "timestamp": "2026-06-01T10:00:00Z"},
      {"turn_index": 1, "speaker": "agent", "text": "Your SSN is 123-45-6789.", "timestamp": "2026-06-01T10:00:04Z"}
    ]
  }'

# Preventive live tool gate (blocks disburse_loan before auth & consent)
curl -X POST http://localhost:8000/api/v1/calls/gate/tool \
  -H "Content-Type: application/json" \
  -d '{"call_id":"call-live-1","tool_call":{"tool_call_id":"tc-1","tool_name":"disburse_loan","authorized":true,"status":"requested","turn_index":1,"timestamp":"2026-06-01T10:00:05Z"}}'
```

OpenAPI interactive docs: `http://localhost:8000/docs`.

## 7. Testing Instructions

```bash
make test
# Or directly:
.venv/Scripts/python.exe -m pytest -v
```
Covers unit (`tests/unit/`), FSM & temporal invariants (`tests/invariants/`), Hypothesis property-based tests, adversarial evasion/injection/false-positive suites (`tests/adversarial/`), concurrent duplicate/backpressure tests (`tests/concurrency/`), FastAPI E2E integration (`tests/integration/`), and performance scale tests (`tests/performance/`).

## 8. Measured Empirical Benchmark Results

Executed on Windows 11 (`Intel64 Family 6 Model 154`, 12 logical CPUs, 15.68 GB RAM, Python 3.12.16, offline deterministic mode, seed `42`):

| Workload | Workers | DB Persistence | Duration (s) | Throughput (calls/s) | P50 (ms) | P95 (ms) | P99 (ms) | Peak Mem (MB) | Precision / Recall / F1 |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| 1,000 calls | 1 | SQLite WAL | 4.128 | 242.24 | 1.840 | 4.847 | 6.249 | 80.14 | 1.000 / 1.000 / 1.000 |
| 1,000 calls | 4 | SQLite WAL | 4.336 | 230.63 | 2.108 | 5.671 | 8.185 | 83.99 | 1.000 / 1.000 / 1.000 |
| 10,000 calls | 4 | SQLite WAL | 44.485 | 224.80 | 1.959 | 5.184 | 7.525 | 82.78 | 1.000 / 1.000 / 1.000 |
| 100,000 calls | 4 | In-Memory (`--no-db`) | 289.793 | 345.07 | 1.798 | 4.335 | 5.807 | 81.43 | 1.000 / 1.000 / 1.000 |

*Note: 100,000 calls/day requires ~1.16 calls/sec average; single-node measured throughput exceeds 220 calls/sec with full SQLite WAL persistence.*

## 9. Known Limitations & Scaling Strategy

- **Known Limitations**: (1) Single-node SQLite WAL limits horizontal multi-pod writes; swap `SQLiteAuditRepository` for a PostgreSQL implementation of `AuditRepository` (`src/database/repository.py`) in multi-replica deployments. (2) Live streaming call buffers (`_live_calls`) live in process memory; use Redis for stateless multi-replica streaming. (3) Pattern/FSM rules target English financial transcripts; non-English calls rely on structured tool events or optional Gemini Layer B. (4) Docker container build/run was not executed live in this environment because the local Docker Desktop engine daemon was stopped (validated `Dockerfile` and `docker-compose.yml` statically).
- **1M Calls/Day Scaling**: See [docs/ARCHITECTURE.md](file:///d:/Downloadss/proj/docs/ARCHITECTURE.md) for Kafka/NATS partitioning by `call_id`, stateless worker autoscaling, PostgreSQL time-partitioning, and OpenTelemetry observability.
