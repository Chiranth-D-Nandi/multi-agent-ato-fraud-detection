# Honesty & Platform Limitations

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Data Honesty
- All events, accounts (`acct_0001`–`acct_0240`), devices (`dev_0001`–`dev_0400`), IPs (reserved RFC 1918 / RFC 5737 ranges only), and payloads are **100% synthetic**.
- Zero real PII is present anywhere in code, fixtures, outputs, or docs (enforced by `tests/test_no_pii.py`).
- Every benchmark number in `docs/METRICS.md` and `README.md` comes directly from `out/summary.json` (enforced by `tests/test_docs_match_metrics.py`).
- Token counts are reported as `0 (LLM off)` when `LLM_MODE=off`; cost is reported as `n/a (no rates configured)` until real rates are placed in `config/prices.json`.

## What Meko Did Not Provide (Handled in Watchtower)
1. **No separate decision-log API:** Trace cards are portal artifacts; our SQL `lineage` table is the canonical audit log.
2. **Conversation sharing within a datapack:** In-datapack access scoping is not a wall around memories; conversations are shared with everyone in the datapack. Therefore we enforce hard separation via two datapacks (`signals` vs `patterns`).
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
- **`#548` interplay & live cloud smoke (2026-12-22):** Authenticated `HTTP 200 text/event-stream` connection to `https://mcp.mekodata.ai/mcp` succeeded and live tool schemas were recorded in `out/selflearning/smoke.json`. On an empty account (`datapack_list -> []`), `datapack_create` returned server-side `INTERNAL_ERROR`, so `selflearning_verify` and `#548` (`context_search_returns_promoted`) remain `TBD-MEASURED` until a datapack UUID is created in the Meko dashboard and passed via `MEKO_DATAPACK_SIGNALS_ID`.
- **Token estimates:** Token figures in `docs/TOKEN-RELEVANCE-METRICS.md` are **estimates** via `ceil(chars / 4)` (`LLM_MODE=off`; no external tokenizer used).

## External-Data Validation Honesty
- `docs/EXTERNAL-VALIDATION.md` reports zero-shot transfer on **CC2026** (`CC0-1.0`, synthetic calibrated against industry stats; mapping fidelity: `approximated`) and **PaySim** (`CC BY-SA 4.0`, simulator calibrated on one month of mobile-money logs; post-transaction balance columns **excluded** to prevent label leakage; days 0–16 only for rings). Neither dataset is real user data, and we do not describe them as unqualified "real-world data."
- PaySim's `n=4` daily control drift window tripped 3 of 5 features due to early-day simulator variance; we report those alerts verbatim rather than retuning thresholds to hide them.
