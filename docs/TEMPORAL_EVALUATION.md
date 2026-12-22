# Temporal Evaluation — Sessionized Adaptive Benchmark

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Mode:** `full` (50 seeds × 3 arms × 6 sessions)
- **Feedback source:** Simulated analyst confirmation (`source=ground_truth`, `actor=harness`)
- **Bootstrap CIs:** 10,000 resamples (`random.Random(20261222)`)

## Adaptive Gain Headline (Sessions 1–2 vs 4–6 & V2 Interception)

| Arm | V2 Lead-Steps (S3–S4) | Δ Lead vs Arm B | V2 Intercepted Before Confirm (mean/session) | F1 (S1–S2) | F1 (S4–S6) | F1 (at ceiling) |
|---|---|---|---|---|---|---|
| Arm A | 15.74 | -7.68 | 3.00 | 0.8571 | 0.8190 | -0.0381 |
| Arm B | 23.42 | +0.00 | 0.00 | 1.0000 | 1.0000 | +0.0000 |
| Arm C | 11.40 | -12.02 | 3.00 | 1.0000 | 1.0000 | +0.0000 |

> **What this means:** F1 is already perfect for Arm C in both windows — the learning shows up in interception timing (`3/3 → 0/3` on revoke), not in F1. Arm A intercepts at confirm via an unconditional `step_up` (overblocks every legit reset); Arm C's V2 intercept is pattern-driven (ablation: R3 reverts to 0 when revoked). Background traffic in `generator/sessions.py` intentionally shifts from login-heavy (S1–S2) to support-heavy (S3–S6) so drift detectors can be evaluated on both stationary and shifted regimes.

## Per-Session Arm C Results

| Session | Variant | F1 (95% CI) | Intercepted Before Confirm | Reuse Citations | Drift Alerts | Promoted (cum.) |
|---|---|---|---|---|---|---|
| S1 | V1 | 1.00 [1.00, 1.00] | 3.00 | 0.00 | 0.00 | 1.00 |
| S2 | V1 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 0.02 | 1.00 |
| S3 | V2 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 2.00 | 1.00 |
| S4 | V2 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 0.02 | 1.00 |
| S5 | V1_PRIME | 1.00 [1.00, 1.00] | 2.00 | 8.00 | 0.02 | 1.00 |
| S6 | V3 | 1.00 [1.00, 1.00] | 2.00 | 0.00 | 0.04 | 2.00 |

## Learning Loop Totals (Arm C)

- `patterns_promoted_arm_c`: **100**
- `reuse_citations_arm_c`: **2200**
- `rediscoveries_arm_c`: **250** *(attacks intercepted without citing an overlapping earlier pattern; 0 means full pattern reuse when applicable)*
- `drift_alerts_arm_c`: **105**
- `staleness_alerts_arm_c`: **201**
- `memory_shortfalls_arm_c`: **94476** *(total `NO MEMORY HIT` decisions in Arm C across all sessions)*

Raw data: `out/sessions/results_sessions.csv`, `out/sessions/summary_sessions.json`, `out/sessions/learning_events.jsonl`.

## R4 — Postgres-Only Ablation (`memory OFF` vs `memory ON`, 10 seeds)

> Closes the rival-admitted gap (*"We did not run a Postgres-only ablation"*). Measured via `audit/run_r4_ablation.py` → `out/sessions/ablation_postgres_only.json`.

| Mode | V2 Intercepted Before Confirm (mean/session) | Reuse Citations | Patterns Promoted | Mean `NO MEMORY HIT` Shortfalls |
|---|---|---|---|---|
| **Memory OFF (SQL-only)** | `0.00` | `0` | `0` | `1998.00` |
| **Memory ON (Arm C)** | `3.00` | `440` | `20` | *see totals above* |
