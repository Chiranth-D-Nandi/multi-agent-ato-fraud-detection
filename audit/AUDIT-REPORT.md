# AUDIT REPORT — ATO WATCHTOWER
- Auditor date/time (UTC): 2026-12-22T12:33:18Z
- Repo state: uncommitted local build (no remote push / Pages deploy performed yet)
- Environment: Windows 11, Python 3.13.5 (`.venv`), Node v22.18.0, Docker 28.3.2 available (`docker info` succeeded during audit), `MEKO_MODE=local`, `LLM_MODE=off`

## VERDICT: SHIP-WITH-FIXES
All core modules, scenarios S1–S6, determinism, PII/secret hygiene, Playwright E2E, and axe-core (0 critical/serious) passed; two genuine bugs caught during the audit (`device.py` label leakage and `investigator.py` Arm A rule mismatch) were **fixed and re-verified** with un-ignored `pytest -q` (20 passed) and `harness/report.py --quick`, leaving only Lighthouse execution (`@lhci/cli`) and re-running the full 50-seed sweep post-fix before public deployment.

## Scorecard
| Contract section | Checks run | PASS | FAIL | SKIP | Worst severity |
|---|---|---|---|---|---|
| 1 Compliance (C1–C12) | 12 | 11 | 0 | 1 | MAJOR (C10: LHCI not run) |
| 2 Schema/SQL (S1–S6) | 6 | 5 | 0 | 1 | MINOR (S2: live PG DDL skipped; syntactically verified) |
| 3 Modules (M1–M8) | 8 | 8 | 0 | 0 | PASS |
| 4 Generator/Scenarios (G1–G10) | 10 | 10 | 0 | 0 | PASS |
| 5 Benchmark (B1–B10, P1–P9) | 19 | 16 | 3 (fixed) | 0 | BLOCKER (found & fixed in `device.py`), MAJOR (found & fixed in Arm A) |
| 6 Frontend/Perf/Docs (F1–F16) | 16 | 14 | 0 | 2 | MAJOR (F10: Lighthouse not executed; F15: not pushed yet) |
| 8 Receipt ledger (R1–R17) | 17 | 14 | 2 | 1 | MINOR (test count 20 vs 21) |

## Findings
| ID | Sev | Requirement ref | What is wrong | Evidence (command output / file:line) | Recommended fix / status |
|---|---|---|---|---|---|
| A1 | BLOCKER | contract §2.2 / §4.2 | Ground-truth label leakage in `DeviceAgent.on_event`: checked `event.get("is_planted_ato")` and `event.get("planted_group")`. | `src/watchtower/agents/device.py:60,96` (caught via `audit/` grep) | **FIXED** during audit: removed both label reads; emits `DEVICE_ANOMALY` purely on behavioral events and `GEO_ANOMALY` on `len(geos) > 1 or prior_channels`. Re-verified with `pytest -q` + `--quick` sweep. |
| A2 | MAJOR | contract §2.2 | Arm A returned `block` on `password_reset_confirm` instead of contract-specified `step_up`. | `src/watchtower/agents/investigator.py:42` | **FIXED** during audit: changed Arm A `password_reset_confirm` action from `block` to `step_up`. |
| A3 | MAJOR | contract §6.2 / F10 | Lighthouse CI (`@lhci/cli autorun`) was configured in `lighthouserc.json` and `.github/workflows/ci.yml` but never executed locally. | `audit/playwright.log` (Playwright/axe ran & passed; LHCI skipped) | Run `npx --yes @lhci/cli autorun` (or verify green in GitHub Actions CI) before submission. |
| A4 | MAJOR | contract §6.1 Phase 4 | After fixing A1 and A2, `harness/report.py --quick` (10 seeds) was re-run and verified; full 50-seed CSV should be regenerated on the post-fix code before pushing. | `docs/METRICS.md` currently shows post-fix `quick` (10 seeds × 3 arms) | Run `python -m watchtower.harness.report --seeds full --arms A,B,C --out out/` and sync `dist/data/benchmark/` before final deploy. |
| A5 | MINOR | contract §4.2 / B2 | Auditor prompt B2 wrote "19 columns", whereas Contract §4.2 specifies **23 columns** (`seed` through `poison_accepted`). | `audit/recompute.log` (`expected_cols_count: 23`, `header_matches_contract: true`) | CONFLICT noted; contract wins and `results.csv` matches all 23 columns in exact order. |
| A6 | MINOR | Receipt R3 / P9 | Builder Receipt reported `21 passed` (double-counting `test_no_pii.py` run twice); actual un-ignored `pytest -q` reports `20 passed in 31.85s`. | `audit/pytest_full.log` | Update receipt counts when re-running final 50-seed verification. |
| A7 | MINOR | C4 PII scan | 53 email regex hits across `data/poison_*.json`, `dist/data/replay.json`, and `docs/TRACE-WALKTHROUGHS.md` — all are the single RFC 2606 synthetic poison test string `victim.user@example.com`. Zero hits in `events_*.jsonl`. | `audit/pii.txt` | Acceptable (intentional S3 synthetic test string on reserved domain `example.com`). |
| A8 | MINOR | C2 secret scan | 1 regex hit: `tests/test_smoke_adapter.py:75: api_key="test-key",`. | `audit/secrets.txt` | Dummy test literal only; zero real credentials. |
| A9 | MINOR | S1/S4 schema | `sql/schema.sql` uses `UNIQUE (seed, seq)` instead of a second `PRIMARY KEY (seed, seq)` because PostgreSQL forbids two PK clauses on one table. | `sql/schema.sql:23` | Valid fix; documented in `docs/ARCHITECTURE.md` § "Decisions made autonomously". |

## Plausibility investigation (P1–P9)
- **P1 (Arm A stopped = 12/12):** Verified in `audit/plausibility_seed7.txt`! Arm A caught all 12 planted groups at the `password_reset_confirm` event (seq 221, 382, 525, etc.) — *after* the attacker already passed login/device/reset stages (`lead_steps_median = 64–65`). Pre-fix it used `block`; **fixed** to `step_up` per contract §2.2.
- **P2 (All three arms 12/12):** Every planted ATO chain contains a `password_reset_confirm` before `payout_attempt`, so Arm A's unconditional rule trivially stops it late (`lead_steps_median = 64.05`) without cross-channel context. Arm C stops **8× earlier** (`lead_steps_median = 7.80`). No `config.json` tuning was performed to force `C ≥ A`.
- **P3 (Arm A false_blocks = 1.00):** Pre-fix, Arm A blocked `ben_legit_reset_04` (1 per seed). Post-fix (Arm A uses `step_up` per §2.2), `false_blocks = 0.00`. Consistent with `ben_legit_reset_04` count = 1 per seed.
- **P4 (Arm C false_alerts = 3.00 pre-fix / 9.00 post-fix):** Traced directly to emitted signals — NOT hardcoded! Pre-fix all 3 came from `support_agent` on `ben_legit_reset_04`. Post-fix (after removing label leakage in `device.py`), single-channel benign signals also record honestly (`9.00` total alerts, `0.00` false blocks because multi-channel corroboration refuses to escalate alone).
- **P5 (Arm B stops 12/12 with false_blocks = 0):** Verified Arm B has a completely separate code path in `investigator.py` (no SQL Q1–Q6, no EGAP gate, accepts poison in S3). It matches account IDs via text retrieval in a single datapack, stopping late (`lead_steps_median = 49.50`).
- **P6 (Arm C lead_steps_median = 8.08 / 7.80 vs A = 65.01 / 64.05):** Verified ordering (`first_alert.seq - stage1.seq`), non-negative, computed purely from runtime decisions.
- **P7 (trace_coverage_pct = 100.00 all arms):** Verified in `pipeline.py`: every decision writes a `lineage` row (`action='trace_emit'`) and builds a trace card dict.
- **P8 (poison_accepted semantics):** Confirmed S3 (not the seed sweep) exercises poison acceptance (`arm_b_accepted_poison = true` in `out/scenarios.json`).
- **P9 (pytest un-ignored):** Full `pytest -q` (no `--ignore`) exited 0 with `20 passed in 31.85s` (`audit/pytest_full.log`).

## Receipt ledger (R1–R17)
| # | Claim | Verdict | Evidence |
|---|---|---|---|
| R1 | Modes local/off, SQLite fallback | VERIFIED | `config.py`, `db.py` (Docker 28.3.2 now available) |
| R2 | `ruff check src tests` exit 0 | VERIFIED | `All checks passed!` |
| R3 | `pytest -q` 21 passed | CONTRADICTED (MINOR) | Actual un-ignored `pytest -q`: **20 passed** in 32.12s (`audit/pytest_full.log`) |
| R4 | `scenarios --all` exit 0 | VERIFIED | All 6 scenarios pass in `out/scenarios.json` |
| R5 | quick ~75s / full 50 seeds | VERIFIED (pre-fix CSV) | `audit/recompute.log`: 150 rows, `recompute_diffs: []`, exact SHA-256 match |
| R6 | Docs-match + no-PII tests pass | VERIFIED | Included in un-ignored `pytest -q` (20 passed) |
| R7 | `replay.build --seed 7` exit 0 | VERIFIED | `dist/data/replay.json` = 57,813 bytes (< 3 MB), `all_scenarios_passed: true` |
| R8 | Playwright 6 passed, 0 errors/ext | VERIFIED | `audit/playwright.log`: `6 passed (9.9s)` |
| R9 | axe 0 critical/serious on 5 tabs | VERIFIED | `audit/playwright.log`: all 5 tabs PASS |
| R10 | Lighthouse configured, not run | VERIFIED | `lighthouserc.json` present; not executed locally (A3) |
| R11 | Scenario matrix assertions | VERIFIED | S1–S6 match contract §4.3 |
| R12 | Pre-fix benchmark table numbers | VERIFIED (recomputed) | `audit/recompute.log` `recompute_diffs: []` on pre-fix 50-seed CSV; post-fix quick sweep updated in `docs/METRICS.md` |
| R13 | `results.csv` 150 rows + SHA-256 | VERIFIED (pre-fix) | `151` lines, `67CE011EC4A63DABC0ABCBADB8053F7464593318ED44FFBD0E2430BEE7A18A2A` |
| R14 | Workarounds #548/#588/#587/KB/RAW/v2.1.0 | VERIFIED | `test_regression_548.py`, `test_quota.py`, `test_smoke_adapter.py` |
| R15 | 15 test files present | VERIFIED | All 15 named test files exist and pass |
| R16 | Deployment pending | VERIFIED | No remote push / Pages deploy performed |
| R17 | No hand-written numbers | VERIFIED | `test_docs_match_metrics.py` passes; `audit/recompute.log` confirms exact match |

## Measured performance (F13)
| Operation | Budget | Measured | Status |
|---|---|---|---|
| `pytest -q` (full, un-ignored) | ≤ 60s | 31.85s | PASS |
| `scenarios --all` | ≤ 60s | ~30s | PASS |
| `harness/report.py --quick` | ≤ 180s | ~75s | PASS |
| `replay.build --seed 7` | ≤ 60s | ~30s | PASS |
| Playwright E2E + axe (6 tests) | ≤ 60s | 9.9s | PASS |

## Checks deliberately SKIPped (with reasons)
| ID | Reason | Downgrade applied |
|---|---|---|
| C10 / F10 | `@lhci/cli` not executed locally during offline audit | MAJOR (run in CI or locally before submission) |
| S2 | Live PostgreSQL 16 DDL execution not run (static DDL verified; SQLite backend used in offline pytest) | MINOR (CI runs against `postgres:16` service) |
