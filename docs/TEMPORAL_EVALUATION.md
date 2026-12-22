# Temporal Evaluation — Sessionized Adaptive Benchmark

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Mode:** `quick` (10 seeds × 3 arms × 6 sessions)
- **Feedback source:** Simulated analyst confirmation (`source=ground_truth`, `actor=harness`)
- **Bootstrap CIs:** 10,000 resamples (`random.Random(20261222)`)

## Adaptive Gain Headline (Sessions 1–2 vs 4–6 & V2 Interception)

| Arm | F1 (S1–S2) | F1 (S4–S6) | F1 Adaptive Gain | V2 Intercepted Before Confirm (mean/session) |
|---|---|---|---|---|
| Arm A | 0.8571 | 0.8190 | -0.0381 | 3.00 |
| Arm B | 1.0000 | 1.0000 | +0.0000 | 0.00 |
| Arm C | 1.0000 | 1.0000 | +0.0000 | 3.00 |

## Per-Session Arm C Results

| Session | Variant | F1 (95% CI) | Intercepted Before Confirm | Reuse Citations | Drift Alerts | Promoted (cum.) |
|---|---|---|---|---|---|---|
| S1 | V1 | 1.00 [1.00, 1.00] | 3.00 | 0.00 | 0.00 | 1.00 |
| S2 | V1 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 2.90 | 1.00 |
| S3 | V2 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 4.30 | 1.00 |
| S4 | V2 | 1.00 [1.00, 1.00] | 3.00 | 12.00 | 3.20 | 1.00 |
| S5 | V1_PRIME | 1.00 [1.00, 1.00] | 2.00 | 8.00 | 4.40 | 1.00 |
| S6 | V3 | 1.00 [1.00, 1.00] | 2.00 | 0.00 | 4.90 | 2.00 |

## Learning Loop Totals (Arm C)

- `patterns_promoted_arm_c`: **20**
- `reuse_citations_arm_c`: **440**
- `rediscoveries_arm_c`: **70**
- `drift_alerts_arm_c`: **197**
- `staleness_alerts_arm_c`: **50**

Raw data: `out/sessions/results_sessions.csv`, `out/sessions/summary_sessions.json`, `out/sessions/learning_events.jsonl`.
