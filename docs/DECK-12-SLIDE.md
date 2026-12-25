# ATO Watchdog 100x: 12-Slide Presentation Deck

> ContextCon: Remember Everything (YugabyteDB x HackerEarth) | Theme 03: Fraud Detection

## Slide 1: Problem
Multi-step account takeovers split weak clues across login, device, SIM, support, and payout channels. Stateless rules miss the chain until payout loss occurs.

## Slide 2: Meko 30% Load-Bearing Matrix
Every Meko primitive drives a decision, score, gate, or trace: Conversations, Memory, Learnings promotion gate, Hybrid Search/Score/Explain, Datapacks, Versioned Artifacts, Decision Traces, and Postgres-in-Context SQL.

## Slide 3: Architecture
Judge Control Room -> MCP/REST Federation (3+ clients, A2A handshake) -> Meko Context Brain -> Postgres-in-Context (`packages/contracts/schema.sql`).

## Slide 4: Postgres-in-Context Fusion
Sliding `1m`/`5m`/`1h` velocity windows, exact join memory fusion, ACID transactional rollback on invariants, relational policy views, temporal graph CTE traversal, and SQL provenance pins (`src/watchtower/core100x/sql_hybrid.py`).

## Slide 5: Anti-Poisoning Promotion Gate
Private scratchpad until 2-agent consensus quorum plus evidence. AgentPoison/MINJA patterns are quarantined automatically with session forensics replay (`src/watchtower/core100x/governance.py`).

## Slide 6: RBAC, ABAC & Zero-Leakage Firewall
Per-role Postgres RLS policies, ABAC session filters, PII tokenization vault, first-class denial traces, and automated zero-leakage verification (`leakage_rate = 0.0`).

## Slide 7: Causal DAG & Time-Travel Replay
Unified causal DAG over turns, retrievals, SQL, writes, tools, and denials with bit-for-bit checkpoint replay, fork-and-rerun counterfactuals, latency attribution (`p50`/`p95`/`p99`), and a 2-minute judge card (`src/watchtower/core100x/tracing_rot.py`).

## Slide 8: 3-Way Statistical Benchmark (`n = 30` runs/arm)
Capsule `7351913f397c87c081dff9ffe75791e2ff2f587fb576e6335dc1f3e58cce569c`: `full` detection `1.0` (`p < 0.05` vs `stateless` `0.8208` and `vector` `0.875`), `max_leakage = 0.0` (`out/benchmark_100x/three_way.json`).

## Slide 9: Cost-Accuracy Pareto Frontier
`full` dominates `vector` on both detection (`1.0` vs `0.875`), false positives (`0.0` vs `0.0583`), p95 latency (`13.88 ms` vs `47.7 ms`), and cost (`$0.003` vs `$0.012`).

## Slide 10: Live Demo (<4:30 Shot-by-Shot)
- `0:00-0:30` Problem + live ATO attack lands
- `0:30-1:30` Velocity SQL + memory fusion blocks it, DAG shows why
- `1:30-2:30` Failure injection (poisoning) -> quarantine catches it
- `2:30-3:30` Checkpoint replay + fork-rerun counterfactual
- `3:30-4:00` 3-way benchmark Pareto frontier
- `4:00-4:30` Zero-login sandbox + Docker one-command invite

## Slide 11: Roadmap & Freeze Window
Contracts frozen, 100x core modules tested, statistical significance gate enforced in CI, buffer for fixes before 17 Jan 2027 deadline, uptime probe ready for 18-24 Jan judging.

## Slide 12: Honest Limits & Call to Action
Synthetic seeded data only, `LLM_MODE=off` default, Meko Cloud `HTTP 500` datapack creation blocker honestly disclosed in [MEKO-SETUP.md](MEKO-SETUP.md). Inspect the live Control Room and reproduce every test offline.
