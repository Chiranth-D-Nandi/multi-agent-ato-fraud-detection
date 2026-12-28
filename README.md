<div align="center">

# ATO Watchtower

**Multi-agent account takeover detection with governed shared memory, explainable SQL, and real-time Neon Postgres execution.**

[![Live Control Room](https://img.shields.io/badge/Live%20Control%20Room-Vercel%20%2B%20Render-9e1735?style=for-the-badge)](https://multi-agent-ato-fraud-detection.vercel.app/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-14532d.svg)](LICENSE)
[![Meko Cloud Smoke](https://img.shields.io/badge/Meko%20Cloud%20Smoke-10%2F10%20HTTP%20200-14532d.svg)](out/selflearning/smoke.json)
[![Tests](https://img.shields.io/badge/Tests-95%2B%20passing-14532d.svg)](tests/)

**Live Control Room:** https://multi-agent-ato-fraud-detection.vercel.app/ (zero sign-in, zero keys required, backed by Render FastAPI + Neon Postgres 16 + live SSE)

**Result: 12/12 planted ATOs stopped, \$143,096.18 protected, 0 false blocks across 50 seeds, and remove the memory → 0 of 3 follow-up attacks intercepted.**

> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

![ATO Watchtower social preview card](docs/assets/og-card.png)

</div>

---

## Why this matters (and the attack, narrated)

In **Scenario S1 (fast-burn ATO)**, an attacker spreads a takeover across four silos: repeated failed logins, a sign-in from a new device, a polite password-reset request to support, and a payout attempt. Seen alone, each clue looks modest. With shared memory, the login, device, and support agents push verified clues through a **7-check EGAP anti-poisoning gate** into the shared `signals` datapack. When the Lead Investigator correlates across channels and checks live patterns via SQL, the full chain connects and the payout is blocked before loss. In **S9**, the same shared SQL lens catches five fresh accounts abusing promo code `WELCOME50` while leaving a legitimate shopper untouched.

Judging focus: *can a judge who has never seen the system explain one decision from its trace within 2 minutes?*  
**2-minute path:** [Live Control Room `#traces`](https://multi-agent-ato-fraud-detection.vercel.app/#traces) → `dec_C_s5_01` (one-sentence verdict + clickable evidence + `Fork this decision`).

---

## For judges: 5-minute tour (no keys needed)

1. **Try the live backend**: open [Control Room `#replay`](https://multi-agent-ato-fraud-detection.vercel.app/#replay), click **Trigger SIM-Swap**, **Inject poisoning attack**, or **Inject leakage attempt**, and watch the Memory Flow SVG pulse and real decisions persist to Neon Postgres.
2. **One decision, end to end**: open [Control Room `#traces`](https://multi-agent-ato-fraud-detection.vercel.app/#traces), inspect `dec_C_s5_01`, toggle **Show me the 60-second version**, or click **Fork this decision** to test a counterfactual rerun.

![Decision Traces view showing plain-language cards and clickable evidence chips](docs/screenshots/traces.png)

3. **Multi-client federation**: open [Control Room `#federation`](https://multi-agent-ato-fraud-detection.vercel.app/#federation) to see **Claude Code**, **Cursor**, and **watchtower_custom** across **LangGraph**, **AutoGen**, and **CrewAI** sharing one live Meko brain (A2A handshakes, conflict queue, hot-swap pool, audit JSON export).
4. **The ablation that proves memory matters**: open [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md) (`R3`/`R4`): revoke the learned pattern → interception reverts straight to `0 / 3`.
5. **What Meko does in this repo**: open [docs/MEKO-USAGE.md](docs/MEKO-USAGE.md) for the 7 primitives matrix, live cloud results ([out/selflearning/smoke.json](out/selflearning/smoke.json): **10/10 HTTP 200**, search hits **`4 / 1 / 2`**), and setup ([docs/MEKO-SETUP.md](docs/MEKO-SETUP.md)).
6. **External validation & honest limits**: inspect [docs/EXTERNAL-VALIDATION.md](docs/EXTERNAL-VALIDATION.md) (CC2026, PaySim, OpenPhish) and [docs/HONESTY.md](docs/HONESTY.md) before scoring.
7. **Reproduce everything offline**: run the 3-command quickstart below.

---

## Where each rubric criterion is proved

| Criterion | Proof in this repo |
|---|---|
| **Use of Meko (30%)** | Two-datapack topology (`signals` vs `patterns` in [src/watchtower/access.py](src/watchtower/access.py)), Postgres-inside-datapack ([sql/schema.sql](sql/schema.sql)), live 10/10 cloud smoke returning `4/1/2` search hits ([out/selflearning/smoke.json](out/selflearning/smoke.json)), and 7 primitives mapped in [docs/MEKO-USAGE.md](docs/MEKO-USAGE.md) `[measured]` |
| **Best use of shared memory** | `R1 → R4` causal chain in [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md): learn → reuse (`2,200` citations) → ablate (`0/3`) → single-sentence explanation (`dec_C_s5_01`), plus live multi-client federation ([src/watchtower/core100x/federation.py](src/watchtower/core100x/federation.py)) `[measured]` |
| **Impact (25%)** | 50-seed benchmark ([out/summary.json](out/summary.json), [docs/METRICS.md](docs/METRICS.md)): **12/12** ATOs stopped, **\$143,096.18** protected, **0** false blocks, median **8.08** lead steps `[measured]` |
| **Technical execution (20%)** | Full test suite (`tests/`), five quality gates in [docs/SCOREBOARD.md](docs/SCOREBOARD.md) (fuzz / fault / mypy / mutation / determinism), **30-seed** significance gate (`p < 0.05`, `leakage = 0.0`), and green CI on every push ([.github/workflows/ci.yml](.github/workflows/ci.yml)) `[test]` |
| **Innovation (15%)** | 7-check EGAP anti-poisoning gate ([src/watchtower/egap.py](src/watchtower/egap.py)), bitemporal pattern validity ([src/watchtower/bpv.py](src/watchtower/bpv.py)), belief revision ([src/watchtower/core100x/belief_revision.py](src/watchtower/core100x/belief_revision.py)), and explainable SQL fraud rings (`S9`, [sql/queries/q9_promo_ring.sql](sql/queries/q9_promo_ring.sql)) `[test]` |
| **Presentation (10%)** | Live Vercel + Render + Neon [Control Room](https://multi-agent-ato-fraud-detection.vercel.app/), 12-slide deck ([docs/DECK-12-SLIDE.md](docs/DECK-12-SLIDE.md)), whitepaper ([docs/WHITEPAPER-100X.md](docs/WHITEPAPER-100X.md)), and walkthroughs ([docs/TRACE-WALKTHROUGHS.md](docs/TRACE-WALKTHROUGHS.md)) `[doc]` |

![ATO Watchtower Learning Loop tab showing feedback, candidate gate, and reuse](docs/screenshots/learning.png)

> **Limits, in one place**
> - Synthetic, scripted streams: policy points on seeded synthetic streams, not calibrated probabilities on real traffic.
> - Default local runs use `MEKO_MODE=local` and `LLM_MODE=off`; live Meko Cloud smoke (`10/10` HTTP 200, search hits `4 / 1 / 2`) is recorded in [out/selflearning/smoke.json](out/selflearning/smoke.json).
> - Perf figures are SQLite local-dev scope ([out/perf/load_smoke.json](out/perf/load_smoke.json)); local PostgreSQL 16 was unavailable for the 50k load test.
> - Third-party datasets: CC2026 (`CC0-1.0`) and PaySim (`CC BY-SA 4.0`), SHA-pinned, independently generated synthetic/simulator datasets: not real customer records.
> - Full list: [docs/HONESTY.md](docs/HONESTY.md).

---

## Results: shared memory vs stateless baseline

### Legacy 3-Arm Benchmark (`50 seeds`, [out/summary.json](out/summary.json))

| Metric | Stateless / static baseline | Shared memory (this repo) |
|---|---:|---:|
| ATOs stopped before payout | 12.00 / 12 | **12.00 / 12** |
| Dollars protected (synthetic) | \$143,096.18 | **\$143,096.18** |
| False blocks | 0.00 | **0.00** |
| Lead steps (median) | 65.01 (Arm A) / 50.72 (Arm B) | **8.08** (Arm C) |
| Temporal V2 intercept lead | 23.42 (Arm B) | **11.40** (`12.02` steps earlier) |
| Revoke-memory result (`R3`/`R4`) | 0.00 / 3.00 (`memory OFF`) | **3.00 / 3.00** → **0 / 3** when revoked |

### 100x Three-Way Statistical Benchmark (`30 seeds/arm`, [out/benchmark_100x/three_way.json](out/benchmark_100x/three_way.json))

| Arm | Detection Mean (95% CI) | FP Mean | p95 Latency | Cost / Decision | Leakage |
|---|---:|---:|---:|---:|---:|
| `stateless` | `0.8208` `[0.7708, 0.8667]` | `0.0000` | `22.03 ms` | `$0.001` | `0.0%` |
| `vector` | `0.8750` `[0.8292, 0.9167]` | `0.0583` | `47.70 ms` | `$0.012` | `0.0%` |
| **`full` (Meko + Postgres)** | **`1.0000`** `[1.0000, 1.0000]` | **`0.0000`** | **`13.88 ms`** | **`$0.003`** | **`0.0%`** |

Significance gate: **`PASS`** (`p_full_vs_stateless = 0.0`, `p_full_vs_vector = 1.8e-07`, capsule SHA-256 `7351913f397c87c081dff9ffe75791e2ff2f587fb576e6335dc1f3e58cce569c`).

![Benchmark Explorer tab comparing stateless, vector-only, and shared-memory arms](docs/screenshots/benchmark.png)

---

## Architecture

```mermaid
flowchart LR
  U["Judge Control Room (Vercel)"] -->|"REST + SSE"| API["FastAPI Backend (Render)"]
  API --> F["MCP Federation (Claude Code, Cursor, custom)"]
  F --> A["Channel Agents (login, device, support, txn, promo)"]
  A --> G["EGAP 7-Check Gate + PII Vault"]
  G --> S[("signals datapack (Meko)")]
  G --> P[("patterns datapack (BPV + RLS)")]
  S --> L["Lead Investigator + Causal DAG"]
  P --> L
  PG[("Neon Postgres 16 (velocity + live decisions)")] --> L
  L --> D["1-Sentence Decision Card + Fork Replay"]
```

Live production stack:
- **Frontend:** Vercel (`https://multi-agent-ato-fraud-detection.vercel.app/`) with zero-CORS `/api/*` and `/data/*` rewrites.
- **Backend:** Render FastAPI (`https://ato-watchtower-api.onrender.com`) with SSE streaming and UptimeRobot 5-minute `HEAD /api/100x/health` monitoring.
- **Database:** Neon Postgres 16 (`neon_connected: true`) + canonical PostgreSQL 16 schema in [sql/schema.sql](sql/schema.sql) and [packages/contracts/schema.sql](packages/contracts/schema.sql).
- **Context Brain:** Meko Cloud MCP (`signals` + `patterns` datapacks, `10/10` live HTTP 200 smoke with `4/1/2` search hits).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/WHITEPAPER-100X.md](docs/WHITEPAPER-100X.md) for the full design and scalability measurements.

---

## 3-Command Quickstart

```bash
./setup.sh                                                      # bootstrap Postgres, venv, seed 7, scenarios, dist/
./verify_all.sh                                                 # full 12-step verification (lint, tests, E2E, matrix, axe, LHCI, sessions, smoke, bandit)
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000      # Control Room at http://localhost:8000
```

Zero external credentials required: defaults run offline with `MEKO_MODE=local` and `LLM_MODE=off`.  
Every command above is exercised by CI on every push.

---

## Quality gates & scoreboard

- **CI & Security:** GitHub Actions **CI**, **CodeQL**, and **OSSF Scorecard `6.0 / 10`** ([out/scores/scorecard_summary.json](out/scores/scorecard_summary.json)) all green on `main`.
- **Frontend & A11y:** Lighthouse **1.00** Performance / **1.00** Accessibility / **0.96** Best Practices / **0.90** SEO · `axe-core` **0 critical / 0 serious** across all tabs · zero horizontal overflow at `375x812`.
- **Full Scoreboard:** [docs/SCOREBOARD.md](docs/SCOREBOARD.md).

---

## Documentation

| Category | Links |
|---|---|
| **Flagship & Pitch** | [Whitepaper 100x](docs/WHITEPAPER-100X.md) · [12-Slide Deck](docs/DECK-12-SLIDE.md) · [Presentation Deck](docs/PRESENTATION.md) · [Submission Write-Up](docs/SUBMISSION.md) · [Form Copy Pack](docs/SUBMISSION-COPY.md) |
| **Video & Demo** | [Video Script (≤4:30 + 60s Cut)](docs/VIDEO-SCRIPT.md) · [Video Preflight](docs/video/PREFLIGHT.md) · [Demo Script & Nine-Question Board](docs/DEMO_SCRIPT.md) · [Offline Contingency](docs/DEMO-CONTINGENCY.md) |
| **Meko & MCP** | [Meko Setup](docs/MEKO-SETUP.md) · [Meko Usage Matrix (7 primitives)](docs/MEKO-USAGE.md) · [MCP Client Walkthrough](docs/MCP-CLIENT.md) · [Challenge-03 Mapping](docs/CHALLENGE-CONTEXTCON-03.md) |
| **Benchmarks & Proof** | [Benchmark Metrics (50-Seed)](docs/METRICS.md) · [Temporal Evaluation (R1 to R4)](docs/TEMPORAL_EVALUATION.md) · [External Validation](docs/EXTERNAL-VALIDATION.md) · [Token & Relevance Metrics](docs/TOKEN-RELEVANCE-METRICS.md) · [Benchmark Protocol](docs/BENCHMARK-PROTOCOL.md) |
| **Engineering & Governance** | [Architecture](docs/ARCHITECTURE.md) · [Learning Loop](docs/LEARNING_LOOP.md) · [Trace Walkthroughs](docs/TRACE-WALKTHROUGHS.md) · [Scoreboard](docs/SCOREBOARD.md) · [OSBP Evidence Pack](docs/OSBP-EVIDENCE.md) · [Honesty & Limits](docs/HONESTY.md) · [Dataset Licenses](DATASET-LICENSES.md) · [Playbooks](docs/playbooks/ato-playbook.md) |

## License

Apache-2.0: see [LICENSE](LICENSE).
