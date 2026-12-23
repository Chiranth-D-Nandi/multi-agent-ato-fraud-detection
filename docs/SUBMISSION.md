# ATO Watchtower: ContextCon Challenge 03 Submission

> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Problem Framing
Account takeovers (ATOs) rarely happen in a single obvious event. Attackers chain weak, individually benign-looking signals across login failures, new devices, support resets, and small probe transactions before initiating a payout. Siloed channel tools miss the cross-channel pattern until the loss has already occurred. **ATO Watchtower** solves this with five deterministic agents sharing governed Meko memory: turning confirmed attacks into reusable, bitemporally valid patterns with zero LLM in the security control flow (`LLM_MODE=off`).

## Architecture Summary (Meko-Native)
- **Two Governed Datapacks:** `signals` (channel agents read/write) vs `patterns` (Lead Investigator / gate write only, `billing_agent` denied in `src/watchtower/access.py`).
- **EGAP Gate (`src/watchtower/egap.py`):** 7 ordered checks before any signal write (citation format, SQL existence, kind↔event type, timestamp window, cross-field consistency, PII filter, duplicate hash).
- **Bitemporal Validity (`src/watchtower/bpv.py`):** `[P:id] [valid_from=...] [valid_to=...|open] [superseded_by=...]` headers mirrored in SQL for point-in-time recall (`q6_patterns_at.sql`).
- **Revocation & Loopjacking Defense (`src/watchtower/revocation.py`):** Serve-time revocation filter + cryptographically bound approvals (`trace_id` + `sha256(canonical_json(request))`).
- **Closed-Loop Learning (`feedback.py`, `learning.py`, `drift.py`):** Anti-forgery feedback → ordered learning gate → approval binding → promotion → PSI/KS drift monitoring.
- **SQL Context & Fraud Rings:** Canonical PostgreSQL 16 schema (`sql/schema.sql`, SQLite offline fallback) + `q1..q6*.sql`, `q8_device_ring.sql`, `q8_ip_ring.sql`, and `q9_promo_ring.sql` (promo-abuse farm ring in **S9** with inline SVG graph).
- **Auditability:** Layer-0 immutable case logs, SQL `lineage`, `tombstones` with re-gated restore, plain-language trace cards, clickable `acct:` Case Timeline drawer (`GET /api/cases/{account_id}`), and `scripts/explain_decision.py`.
- **Cloud Status:** Authenticated SSE handshake to `https://mcp.mekodata.ai/mcp` verified. On an empty account, `datapack_create` returned server-side `INTERNAL_ERROR` (documented in [MEKO-SETUP.md](MEKO-SETUP.md)). Automated CI/benchmarks run on `MEKO_MODE=local` dev fallback.

## Measured Results (Synthetic Seeded Benchmarks)

### Legacy 3-Arm Benchmark (`out/summary.json`, 50 seeds × 3 arms, bootstrap 95% CIs)

| Arm | Stopped Before Payout | False Blocks | False Alerts (Step-Up) | Lead Steps Median | Synthetic $ Protected (not real loss) |
|---|---:|---:|---:|---:|---:|
| **A (Stateless)** | 12.00 / 12 | 0.00 | 0.00 | 65.01 | $143,096.18 |
| **B (Vector-only)** | 12.00 / 12 | 0.00 | 0.00 | 50.72 | $143,096.18 |
| **C (Full Watchtower)** | **12.00 / 12** | **0.00** | **9.00** | **8.08** | $143,096.18 |

**Honest Operating-Point Note on `false_alerts = 9.00`:** Arm C intentionally trades **9.00 benign `STEP_UP` challenges per seed (`0.75` per caught ATO, `0.00` hard false blocks)** to intercept multi-step takeovers **`42.64` steps earlier than Arm B** and **`56.93` steps earlier than Arm A**. We do **not** alter `out/raw/results.csv` to hide this analyst-friction tradeoff.

### Temporal Causal Proof (`out/sessions/summary_sessions.json`, `out/sessions/ablation_postgres_only.json`)
- **R1 (Un-adapted):** `0 / 3` sub-threshold V2 attacks stopped before confirm.
- **R2 (After learning, 50 seeds):** `3 / 3` stopped before confirm (`lead_steps = 11.40` vs Arm B `23.42`, `Δ −12.02`; `100` promoted patterns, `2,200` cross-agent reuse citations, `94,476` honest `NO MEMORY HIT` shortfalls).
- **R3 (Revoke mid-stream):** **`0 / 3`** stopped.
- **R4 (Postgres-only ablation, `memory OFF`, 10 seeds):** **`0.00 / 3.00`** stopped (`0` reuse citations, `1,998` shortfalls) vs **`3.00 / 3.00`** with `memory ON`.

## Limitations & Non-Goals
- Not calibrated production fraud probabilities, not deployed at a bank, and no regulatory approval claimed.
- Benchmark feedback is simulated from planted ground truth (`source='ground_truth'`, `actor='harness'`).
- CC2026 (`CC0-1.0`) and PaySim (`CC BY-SA 4.0`) are independently generated synthetic/simulator datasets, not real customer data. OpenPhish (`non-commercial, no redistribution`) raw rows stay gitignored.
- No LLM runs in decision control flow (`LLM_MODE=off`), and lexical/statistical limits apply to deterministic matching.

## Reproduce Every Result
```bash
./setup.sh
./verify_all.sh
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000
PYTHONPATH=src python scripts/explain_decision.py --scenario S1 --out docs/explanations/
```
