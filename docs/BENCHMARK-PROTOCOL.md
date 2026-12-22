# Benchmark Protocol

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Seeds
- **Quick (`--quick`):** 10 seeds — `[7, 42, 1337, 101..107]`
- **Full (`--seeds full`):** 50 seeds — `[7, 42, 1337, 101..147]`

Every `(seed, arm)` runs on the exact same bit-for-bit reproducible `events_{seed}.jsonl` file (~2,000 events, 12 planted ATO groups, 6 benign lookalikes).

## Arms
- **Arm A — Stateless Baseline:** No memory, no cross-event SQL, no pattern recall. Blocks every `password_reset_confirm` (causes false blocks on `ben_legit_reset_04` and misses slow multi-signal attacks).
- **Arm B — Vector-Only Memory:** Single datapack, FTS5 keyword recall only, no velocity SQL, no patterns datapack, no EGAP gate, no BPV, no revocation. Accepts poisoned writes in Scenario S3.
- **Arm C — Full ATO Watchtower:** All 5 agents, Q1–Q6 velocity/entity SQL, EGAP gate, BPV supersession, revocation + approval binding, two-datapack separation.

## Metric Definitions
- `stopped_before_payout`: Planted ATO groups (of 12) whose payout was blocked or preceded by an earlier `step_up`/`block` alert.
- `dollar_protected`: Sum of `amount_usd` for stopped planted payouts.
- `false_alerts`: Signals emitted whose cited events all belong to `benign_group` groups.
- `false_blocks`: `block` decisions on events with `benign_group != NULL`.
- `lead_steps_median`: Median `(seq of first alert) - (seq of stage-1 probe)` across stopped ATO groups.
- `trace_coverage_pct`: Percentage of decisions with ≥1 `lineage` row and emitted trace record.
- `cost_usd`: `tokens_in / 1e6 * rate_in + tokens_out / 1e6 * rate_out + cache_read_tokens / 1e6 * rate_cache`. When `config/prices.json` rates are `null`, reported honestly as `n/a (no rates configured)`. **Note:** token reduction is not cost reduction.

## Confidence Intervals
- 95% bootstrap confidence intervals with `B = 10,000` resamples using deterministic `random.Random(20261222)`.

## Limits
- Synthetic streams cannot replace calibrated evaluation on real production traffic.
- All results are reproducible from `python -m watchtower.harness.report`.
