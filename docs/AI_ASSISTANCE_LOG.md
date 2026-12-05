# AI Assistance Audit Log

This log records genuine AI-assisted engineering iterations, defects exposed during automated execution/testing, root-cause diagnoses, and verified fixes.

---

## Entry 1 — ReDoS Nested-Quantifier Heuristic False Positive Rejecting Valid Policies

- **AI Tool / Model**: Antigravity coding assistant (Gemini 4 Hydrogen High).
- **Task Performed**: Implementing ReDoS safety validation (`validate_regex_safety`) in `src/policies/loader.py` alongside external YAML rules in `policies/v1.0.0.yaml` and `policies/v1.1.0.yaml`.
- **Generated Implementation**:
  ```python
  _REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*?{]")
  ```
- **Incorrect Assumption / Faulty Implementation**:
  The generated heuristic included `?` in the outer quantifier class `[+*?{]`, assuming any group containing `+` or `*` followed by `?` (such as `(?:current\s+)?`) constitutes catastrophic backtracking.
- **Test / Debugging Method That Exposed the Issue**:
  Executing the bootstrap evaluation pipeline (`python -m scripts.bootstrap_eval`) against the real external policy bundles failed immediately at startup with:
  `src.policies.loader.PolicyLoadError: Potentially unsafe nested quantifier in regex: \byour\s+(?:current\s+)?(?:account\s+balance|outstanding\s+balance|loan\s+balance)\s+is\s+(?:rs\.?|inr|\$|usd)?\s*\d+`
- **Technical Diagnosis**:
  Catastrophic backtracking (exponential ReDoS) requires an **unbounded repeating outer quantifier** (`+`, `*`, or `{m,}`) wrapping an inner unbounded quantifier (`+` or `*`). An optional group `(?:current\s+)?` has an outer quantifier `?` (0 or 1 repetition), which is strictly bounded to at most 1 match attempt and cannot cause exponential backtracking. Including `?` rejected legitimate optional non-capturing groups in financial regex rules.
- **Corrective Implementation**:
  Updated `_REDOS_NESTED_QUANTIFIER_RE` in `src/policies/loader.py` to match only unbounded outer quantifiers (`[+*{]`):
  ```python
  _REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")
  ```
  Added an explicit regression test in `tests/unit/test_policy_engine.py` (`test_redos_nested_quantifier_blocked`) asserting both that `(a+)+$` is rejected AND that `\b(?:current\s+)?balance\s+is\s+\d+` is accepted.
- **Verification After Correction**:
  Re-ran `.venv\Scripts\python.exe -m scripts.bootstrap_eval` (exited `0`, loaded both `v1.0.0` and `v1.1.0` policy bundles cleanly, audited 200 calls and ran 1,500-call benchmark with `F1=1.0`) and verified `pytest tests/unit/test_policy_engine.py` passes.

---

## Entry 2 — Python 3.12 Deprecated `datetime.utcnow()` and Ruff Lint Enforcement

- **AI Tool / Model**: Antigravity coding assistant (Gemini 4 Hydrogen High).
- **Task Performed**: Implementing `SQLiteAuditRepository` (`src/database/sqlite_repo.py`) and benchmark/generator timestamps.
- **Generated Implementation**: Used `datetime.utcnow().isoformat()` in `mark_event_processed` and `save_policy_version`.
- **Test / Debugging Method That Exposed the Issue**:
  Running `ruff check src datasets benchmarks scripts` against Python 3.12 (`target-version = "py312"`) flagged timezone-naive `utcnow()` usage and outdated `typing.Iterator` / `asyncio.TimeoutError` aliases (`UP017`, `UP035`, `UP041`).
- **Technical Diagnosis**:
  `datetime.utcnow()` returns a timezone-naive `datetime` and is deprecated in Python 3.12. Mixing naive ISO timestamps with `datetime.now(timezone.utc)` creates inconsistent `Z`/`+00:00` suffixes in SQLite chronological ordering (`created_at DESC`).
- **Corrective Implementation**:
  Replaced `datetime.utcnow()` with `datetime.now(UTC)` across `src/database/sqlite_repo.py` and applied `UP017`/`UP035`/`UP041` Python 3.12 updates across backend modules.
- **Verification After Correction**:
  `ruff check src datasets benchmarks scripts` exited `0` with all checks passing, and full `pytest` suite passes without deprecation warnings.
