# ATO Watchtower — Benchmark Metrics

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Mode:** `full` (50 seeds × 3 arms)
- **Bootstrap CIs:** 10000 resamples (`random.Random(20261222)`)
- **LLM tokens:** `0 (LLM off)` · **Cost:** `n/a (no rates configured)`

| Metric | Arm A (Stateless) | Arm B (Vector-only) | Arm C (Full Watchtower, 95% CI) |
|---|---|---|---|
| stopped_before_payout (of 12) | 12.00 | 12.00 | 12.00 [12.00, 12.00] |
| dollar_protected ($) | 143096.18 | 143096.18 | 143096.18 [138075.90, 148414.08] |
| false_alerts | 0.00 | 0.00 | 9.00 [9.00, 9.00] |
| false_blocks | 0.00 | 0.00 | 0.00 [0.00, 0.00] |
| lead_steps_median | 65.01 | 50.72 | 8.08 [7.85, 8.32] |
| trace_coverage_pct (%) | 100.00 | 100.00 | 100.00 [100.00, 100.00] |
| cost_usd | n/a (no rates configured) | n/a (no rates configured) | n/a (no rates configured) |

Raw data: `out/raw/results.csv`, `out/raw/decisions.csv`, `out/summary.json`.
