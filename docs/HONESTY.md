# Honesty & Platform Limitations

> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Data Honesty
- All events, accounts (`acct_0001`–`acct_0240`), devices (`dev_0001`–`dev_0400`), IPs (reserved RFC 1918 / RFC 5737 ranges only), and payloads are **100% synthetic**.
- Zero real PII is present anywhere in code, fixtures, outputs, or docs (enforced by `tests/test_no_pii.py`).
- Every benchmark number in `docs/METRICS.md` and `README.md` comes directly from `out/summary.json` (enforced by `tests/test_docs_match_metrics.py`).
- Token counts are reported as `0 (LLM off)` when `LLM_MODE=off`, and cost is reported as `n/a (no rates configured)` until real rates are placed in `config/prices.json`.

## What Meko Did Not Provide (Handled in Watchtower)
1. **No separate decision-log API:** Trace cards are portal artifacts, and our SQL `lineage` table is the canonical audit log.
2. **Conversation sharing within a datapack:** In-datapack access scoping is not a wall around memories, because conversations are shared with everyone in the datapack. Therefore we enforce hard separation via two datapacks (`signals` vs `patterns`).
3. **One-way irreversible promotion (`memory_promote`):** Promoted learnings cannot be un-promoted via MCP. Supersession and revocation are modeled in our SQL (`patterns`, `revocations`) and mirrored into `[P:...]` memory headers.
4. **Usage counter quirk (issue #587):** Cloud usage counters may stay 0, so `QuotaLedger` tracks every outbound call independently from call #1.
5. **Promoted memory recall quirk (issue #548):** Defense-in-depth `bpv.filter_search_hits` cross-checks search hits against authoritative SQL Q6.
6. **Stale repeated search quirk (issue #588):** Monotonic `memory_seq` tie-break keeps newly added memories visible on the very next search.
7. **PDF/JSON/XML KB bugs (issues #576/#577/#538):** KB ingestion enforces Markdown-only documents.
8. **Artifact 30-day soft expiry / 5 MB cap:** Risk cards are kept well under 100 KB JSON and mirrored into `dist/` for zero-dependency replay during judging.

## Phase 2 Feedback & Temporal Benchmark Disclosure
- Feedback in the sessionized benchmark (`src/watchtower/harness/sessions.py`) is **simulated from planted ground truth** (`source='ground_truth'`, `actor='harness'`) standing in for delayed analyst confirmation.
- The interactive analyst endpoint (`POST /api/feedback`) exists and applies the same anti-forgery checks (no agent self-confirmation, valid `decision_id`/`event_id`, strength consistency, deduplication), though it is not exercised by the automated sweep.
- Session sweep seed count is stated explicitly in `docs/TEMPORAL_EVALUATION.md` (`full` = 50 seeds × 3 arms × 6 sessions).
- **Candidate generation disclosure (F2):** In the benchmark harness, candidate text is a deterministic template assembled from the confirmed attack's own cited evidence events (`event_type` and `payload_text`), and proposals fire once per variant transition (`V1`, `V3`) for reproducibility. The gate, anti-forgery checks, approval binding, promotion, Q6 recall, and cross-agent reuse are the system under test.
- **Engineered drift disclosure (F3):** Background traffic proportions in `generator/sessions.py` shift between sessions 1–2 (login-heavy) and sessions 3–6 (support-heavy) so drift detectors can be evaluated against both stationary (`S1→S2`) and shifted (`S2→S3`) regimes.

## Phase 3 Meko Self-Learning & Shortfall Honesty
- **Cloud-only self-learning:** `selflearning_status`, `selflearning_query_log`, `selflearning_shortfalls`, and `selflearning_verify` are Meko Cloud features. In local offline mode (`MEKO_MODE=local`), `LocalMekoAdapter` returns `{"available": false, "reason": ...}` and never simulates cloud verdicts.
- **`#548` interplay & live cloud smoke (resolved 2026-12-26):** Both datapacks (`signals` and `patterns`) were provisioned in Meko Cloud (`HTTP 201`) and all **10/10** MCP calls in `out/selflearning/smoke.json` succeeded with HTTP 200 (`274 ms` to `1422 ms`) after adding `Accept: application/json, text/event-stream` and SSE parsing to `cloud_meko.py`. Live measurement confirmed `context_search_returns_promoted: false` (`0` hits across 3 search queries after `memory_add_*`), `selflearning_status` required `conversation_id`, and `selflearning_verify` rejected the `prompt` keyword argument under Meko's current FastMCP schema. Watchtower therefore keeps `bpv.filter_search_hits` + SQL Q6 as load-bearing defense in depth.
- **Token estimates:** Token figures in `docs/TOKEN-RELEVANCE-METRICS.md` are **estimates** via `ceil(chars / 4)` (`LLM_MODE=off`, no external tokenizer used).

## External-Data Validation Honesty
- `docs/EXTERNAL-VALIDATION.md` reports zero-shot transfer on **CC2026** (`CC0-1.0`, synthetic calibrated against industry stats, mapping fidelity: `approximated`) and **PaySim** (`CC BY-SA 4.0`, simulator calibrated on one month of mobile-money logs, post-transaction balance columns **excluded** to prevent label leakage, days 0–16 only for rings). Neither dataset is real user data, and we do not describe them as unqualified "real-world data."
- PaySim's `n=4` daily control drift window tripped 3 of 5 features due to early-day simulator variance. We report those alerts verbatim rather than retuning thresholds to hide them.

## Security Tool Findings & False-Positive Justifications
- **Bandit (`audit/bandit.json`, `out/scores/bandit_summary.json`):** `0` HIGH, `4` MEDIUM (`B608` in `src/watchtower/db.py`), `9` LOW. All 4 MEDIUM `B608` findings are verified false positives (no `# nosec` silent skips):
  1. `src/watchtower/db.py:287`: `DELETE FROM {t};` iterates over a hardcoded literal list of internal table names inside `reset_tables()`.
  2. `src/watchtower/db.py:376`: `SELECT * FROM events WHERE event_id IN ({placeholders})` interpolates only `",".join("?" for _ in event_ids)` while binding all values via SQL parameters.
  3. `src/watchtower/db.py:788`: `SELECT count(*) AS c FROM {table}` (Postgres branch) is guarded by a strict allow-list check (`if table not in allowed: raise ValueError(...)`).
  4. `src/watchtower/db.py:790`: identical allow-listed `table` query on the SQLite branch.
- **Fairness slice audit (`out/external/cc2026_fairness.json`):** Measured on synthetic third-party data (CC2026, total ATO `n=447`). Small slice counts (especially `Other` gender `ato_n=8` and individual states `ato_n=10–17`) make recall deltas noisy. This is a methodology demonstration, **not** a fairness certification.
- **Coverage & pip-audit:** Coverage (`79%` line coverage across `src/watchtower`) is measured via `pytest --cov=watchtower`. `pip-audit` initially flagged `CVE-2025-71176` (`PYSEC-2026-1845`) in dev dependency `pytest 8.4.2`, so we upgraded `requirements.txt` to `pytest>=9.0.3,<10` and re-verified (`0` known vulnerabilities across all scanned dependencies in `out/scores/pip_audit_summary.json`).

## Feature Push (F1–F4) Disclosures
- **Interactive Learning Loop (F1):** The Control Room's "Confirm fraud" / "False positive" / "Propose pattern" / "Approve" actions run the **exact same** anti-forgery checks, learning gate, and `bpv.promote` path as the benchmark harness (no bypasses, no demo mode).
- **Promo-Abuse Scenario S9 (F2):** `S9` is a self-contained scenario demonstrating `q9_promo_ring.sql` and inline SVG hub-and-spoke rendering. It is **not** a new benchmark arm (`out/raw/results.csv` untouched).
- **Threat-Intel Sample (F3):** Real domains from **OpenPhish Community Feed** (`2026-12-23`, non-commercial research, no redistribution) stay gitignored in `data/intel/`. Only aggregate EGAP counts are committed (`out/intel/ingest_summary.json`).
- **Case Timeline Summary (F4):** The one-line kill-chain summary in `GET /api/cases/{account_id}` is deterministically rule-generated from real event/decision fields: no LLM runs (`LLM_MODE=off`).

## Environment Blockers & MAX-OUT Status Disclosures
- **C2: Dual-backend (PostgreSQL) scalability:** Local PostgreSQL 16 is not running in this environment (`psql` not installed, `127.0.0.1:5432` closed). Scalability figures in `out/perf/load_smoke.json` are **SQLite local-dev only**. No PostgreSQL throughput numbers are claimed or fabricated.
- **A2: Hash-pinning (`Pinned-Dependencies`):** `e2e/package-lock.json` commits npm SHA-512 integrity hashes, while Python `requirements.txt` uses bounded version ranges (including `hypothesis>=6.100,<7` and `mypy>=1.10`) for Windows/Linux wheel compatibility.
- **A5: Signed GitHub Release:** GitHub CLI (`gh`) is not installed in this environment, so tag/attestation signing (`v1.0.0-ctxcon`) requires human execution or `gh` setup.
- **B2: Mutation testing:** `mutmut` requires POSIX `fork()` and is unavailable on Windows, so `scripts/mutation_check.py` runs isolated single-point semantic mutations across `egap.py`, `bpv.py`, and `revocation.py` (`audit/mutation_report.txt`, `out/scores/mutation_summary.json`).
- **G: People's Choice share kit:** External sharing assets are omitted until official event promotion rules are confirmed directly (zero rule-breaking).
