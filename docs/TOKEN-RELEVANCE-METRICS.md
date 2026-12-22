# Token & Relevance Metrics

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

All token numbers below are **ESTIMATES** computed with the deterministic `ceil(chars / 4)` heuristic (`LLM_MODE=off`, no external tokenizer or per-model pricing claims). Source of truth: `out/perf/token_metrics.json`.

## 1. Memory Write Efficiency (Compression)
| Metric | Value | Source |
|---|---|---|
| Seed-7 raw stream events | `2000` | `data/events_7.jsonl` |
| Seed-7 raw event chars | `683119` | `data/events_7.jsonl` |
| Seed-7 raw event tokens (**ESTIMATE**) | `170780` | `ceil(chars / 4)` |
| Approved patterns (50 seeds total) | `100` | `out/sessions/learning_events.jsonl` |
| Approved patterns chars (50 seeds total) | `19338` | `out/sessions/learning_events.jsonl` |
| Approved patterns tokens (**ESTIMATE**, 50 seeds total) | `4835` | `ceil(chars / 4)` |
| Avg approved pattern chars per seed | `386.8` | `19338 / 50` |
| Raw-to-pattern compression ratio | `1766.3` | `683119 / 386.8` |

## 2. Reuse vs Shortfall (50-Seed Sessionized Sweep)
| Metric | Value |
|---|---|
| `patterns_promoted_arm_c` | `100` |
| `reuse_citations_arm_c` | `2200` |
| `rediscoveries_arm_c` | `250` |
| `drift_alerts_arm_c` | `105` |
| `staleness_alerts_arm_c` | `201` |
| R4 `memory OFF` mean `NO MEMORY HIT` shortfalls | `1998` |

## 3. Search Relevance & Live Cloud Smoke
- Live MCP smoke status (`out/selflearning/smoke.json`): `partial_server_error` (`calls_recorded`: `5`, `real_cloud_mcp_connected`: `true`).
- Re-run: `PYTHONPATH=src python scripts/token_metrics.py`.
