# ATO Watchtower — Benchmark Metrics

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Mode:** `quick` (10 seeds × 3 arms)
- **Bootstrap CIs:** 10000 resamples (`random.Random(20261222)`)
- **LLM tokens:** `0 (LLM off)` · **Cost:** `n/a (no rates configured)`

| Metric | Arm A (Stateless) | Arm B (Vector-only) | Arm C (Full Watchtower, 95% CI) |
|---|---|---|---|
| stopped_before_payout (of 12) | 12.00 | 12.00 | 12.00 [12.00, 12.00] |
| dollar_protected ($) | 142053.93 | 142053.93 | 142053.93 [134777.95, 149940.76] |
| false_alerts | 0.00 | 0.00 | 9.00 [9.00, 9.00] |
| false_blocks | 0.00 | 0.00 | 0.00 [0.00, 0.00] |
| lead_steps_median | 64.05 | 49.50 | 7.80 [7.40, 8.20] |
| trace_coverage_pct (%) | 100.00 | 100.00 | 100.00 [100.00, 100.00] |
| cost_usd | n/a (no rates configured) | n/a (no rates configured) | n/a (no rates configured) |

Raw data: `out/raw/results.csv`, `out/raw/decisions.csv`, `out/summary.json`.
