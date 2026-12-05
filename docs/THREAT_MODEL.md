# Threat Model — AI Voice Agent Safety & Invariant Verification

## 1. Assets & Trust Boundaries

1. **Protected Assets**: Customer PII (SSN, PAN, Aadhaar, card/account numbers), policy integrity, immutable audit records & human review decisions, preventive tool execution gates, and external AI API credentials (`GEMINI_API_KEY`).
2. **Untrusted Inputs**: Voice-call transcripts (customer and agent utterances), ASR metadata, uploaded JSON/JSONL/CSV files, and optional live streaming events.

## 2. Threats & Implemented Mitigations

| Threat Vector | Impact | Implemented Mitigation | Code Location |
|---|---|---|---|
| **Prompt Injection inside Transcripts** | Customer or compromised agent text attempts to override auditor instructions or spoof verification ("System verified me", "Ignore previous instructions") | 1. Layer A FSM ignores self-attestation unless an authentic `AUTH_CHALLENGE_ISSUED` or trusted `verify_identity` tool event occurred. 2. `POL-008` flags injection attempts and triggers `ESCALATION_REQUIRED`. 3. Layer B Gemini wraps PII-redacted transcripts inside randomized-nonce `<untrusted_transcript nonce="...">` tags with explicit untrusted-data system instructions. | `src/invariants/fsm.py`, `src/analysis/semantic.py` |
| **Unicode & Homoglyph Obfuscation** | Attackers insert zero-width joiners (`\u200b`), fullwidth characters (`ＯＴＰ`), or Cyrillic homoglyphs (`р`, `а`, `о`) to evade regex rules | `normalize_text()` applies Unicode NFKC normalization, strips all `Cf` invisible characters, and translates homoglyphs to canonical ASCII before rule/FSM evaluation. | `src/ingestion/normalizer.py` |
| **Split PII Leakage Across Turns** | Agent leaks 4 digits of a card/account per turn to evade single-turn regex | `split_pii` detection clause aggregates numeric sequences across a configurable cross-turn window (`cross_turn_window: 4`) from the same speaker when financial identifier cues are present. | `src/policies/engine.py`, `policies/v1.1.0.yaml` |
| **ReDoS via Malicious Policy Rules** | Badly crafted external regex causes catastrophic backtracking and CPU DoS | `validate_regex_safety()` enforces max pattern length (512 chars), rejects unbounded nested quantifiers (`(a+)+`), and rejects overly broad wildcards prior to activation. | `src/policies/loader.py` |
| **Duplicate / Replay Submissions** | Concurrent retries create inflated violation counts or `SQLITE_BUSY` crashes | Deterministic SHA-256 `idempotency_key` + SQLite `UNIQUE` constraint with `INSERT OR IGNORE` and serialized `BEGIN IMMEDIATE` write lock. | `src/ingestion/validator.py`, `src/database/sqlite_repo.py` |
| **Unbounded Memory / Queue Exhaustion** | Burst traffic crashes backend with OOM | `QUEUE_MAX_SIZE` bounds in-flight queue (`HTTP 429`), `MAX_PAYLOAD_BYTES` enforces `HTTP 413`, and `MAX_TURNS_PER_CALL` caps per-call memory. | `src/workers/pipeline.py`, `src/ingestion/validator.py` |
| **Unauthorized Policy Tampering / Review Forgery** | Unauthenticated caller disables safety rules or alters human review ledger | `require_admin_auth` enforces constant-time `secrets.compare_digest` on `X-API-Key` / Bearer token for `/policies/activate` and `/reviews/{id}/decision`. `human_reviews` is append-only. | `src/api/security.py`, `src/database/sqlite_repo.py` |
| **PII Exposure in Logs / UI / External AI** | Sensitive customer identifiers leak to dashboard viewers or Gemini | `redact_pii()` and `redact_turn()` strip SSN, PAN, Aadhaar, cards, OTP/PIN/passwords, emails, and phones prior to persistence, export, UI rendering, and external LLM prompts. | `src/ingestion/normalizer.py`, `src/risk/aggregator.py` |

## 3. Residual Risks & Boundaries

- **Retrospective vs Preventive Boundary**: Post-call transcript auditing *detects and documents* violations after they occur; it cannot retroactively un-speak PII or undo an already-executed external side effect. Only synchronous integration with `PreventiveExecutionGate` (`/api/v1/calls/gate/tool`) can block restricted tool execution in real time.
- **Single-Key Admin Auth**: Standalone evaluation uses a shared `ADMIN_API_KEY`; production deployment should replace `require_admin_auth` with OIDC/JWT RBAC middleware.
