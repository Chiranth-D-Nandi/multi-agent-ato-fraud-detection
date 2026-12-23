# ATO Watchtower
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection)

**Live Control Room:** https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/: **no sign-in, no keys, runs offline by default.**

**Result: 12/12 planted ATOs stopped, \$143,096.18 protected, 0 false blocks across 50 seeds: and remove the memory → 0 of 3 follow-up attacks intercepted.**

> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## The attack, narrated

In Scenario S1 (fast-burn ATO), an attacker tries repeated failed logins, signs in from a new device, asks support for a password reset, and attempts a payout. Alone, each clue looks modest. The login agent logs its verified warning to the shared `signals` datapack; the device and support agents add theirs through the 7-check EGAP gate. When the Lead Investigator reads across those channels and matches live patterns via SQL, the harmless-looking steps connect and the payout is blocked before loss. In S9, the same shared SQL lens catches five fresh accounts sharing promo code `WELCOME50` while leaving a legitimate shopper alone.

Judging focus: *can a judge who has never seen the system explain one decision from its trace within 2 minutes?* **2-minute path:** Control Room → `#traces` → `dec_C_s5_01` (the single-sentence decision card).

## For judges: 5-minute tour (no keys needed)

1. **Results**: open [docs/METRICS.md](docs/METRICS.md) to inspect the 3-arm, 50-seed table (Arm C vs stateless baseline).
2. **One decision, end to end**: open the [Control Room `#traces`](https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/#traces), pick `dec_C_s5_01`, read the one-sentence explanation, and toggle the 60-second full trace.

![Decision Traces view showing plain-language cards and clickable evidence chips](docs/screenshots/traces.png)

3. **The ablation that proves memory matters**: open [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md) (`R3`/`R4`): revoke the learned pattern → interception reverts to `0`.
4. **What Meko does in this repo**: open [docs/MEKO-USAGE.md](docs/MEKO-USAGE.md) for the 7 primitives matrix and setup details ([docs/MEKO-SETUP.md](docs/MEKO-SETUP.md)).
5. **External validation**: open [docs/EXTERNAL-VALIDATION.md](docs/EXTERNAL-VALIDATION.md) for CC2026 + PaySim with SHA-256 pins and OpenPhish feed counts.
6. **Everything we cannot do**: open [docs/HONESTY.md](docs/HONESTY.md) for limits; read before you score.
7. **Reproduce it**: run the 3-command quickstart below.

## Where each rubric criterion is proved

| Criterion | Proof in this repo |
|---|---|
| **Use of Meko (30%)** | Two-datapack topology (`signals` vs `patterns` in [src/watchtower/access.py](src/watchtower/access.py)), Postgres-inside-datapack ([sql/schema.sql](sql/schema.sql)), and 7 primitives mapped in [docs/MEKO-USAGE.md](docs/MEKO-USAGE.md) `[doc]` |
| **Best use of shared memory** | `R1 → R4` chain in [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md): learn → reuse (`2,200` citations) → ablate (`0/3`) → single-sentence explanation (`dec_C_s5_01`) `[measured]` |
| **Impact (25%)** | 50-seed benchmark ([out/summary.json](out/summary.json), [docs/METRICS.md](docs/METRICS.md)): **12/12** ATOs stopped, **\$143,096.18** protected, **0** false blocks, median **8.08** lead steps `[measured]` |
| **Technical execution (20%)** | Full test suite (`tests/`), five quality gates in [docs/SCOREBOARD.md](docs/SCOREBOARD.md) (fuzz / fault / mypy / mutation / determinism), and CI on every push ([.github/workflows/ci.yml](.github/workflows/ci.yml)) `[test]` |
| **Innovation (15%)** | 7-check EGAP anti-poisoning gate ([src/watchtower/egap.py](src/watchtower/egap.py)), bitemporal pattern validity ([src/watchtower/bpv.py](src/watchtower/bpv.py)), and explainable SQL fraud rings (`S9`, [sql/queries/q9_promo_ring.sql](sql/queries/q9_promo_ring.sql)) `[test]` |
| **Presentation (10%)** | Live [Control Room](https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/), 2-minute walkthroughs ([docs/TRACE-WALKTHROUGHS.md](docs/TRACE-WALKTHROUGHS.md)), and social card ([docs/assets/og-card.png](docs/assets/og-card.png)) `[doc]` |

![ATO Watchtower Learning Loop tab showing feedback, candidate gate, and reuse](docs/screenshots/learning.png)

> **Limits, in one place**
> - Synthetic, scripted streams: policy points on seeded synthetic streams, not calibrated probabilities on real traffic.
> - Default runs are local (`MEKO_MODE=local`, `LLM_MODE=off`); cloud SSE handshake is documented in [docs/MEKO-USAGE.md](docs/MEKO-USAGE.md) and [docs/HONESTY.md](docs/HONESTY.md).
> - Perf figures are SQLite local-dev scope ([out/perf/load_smoke.json](out/perf/load_smoke.json)); local PostgreSQL 16 was unavailable for the 50k load test.
> - Third-party datasets: CC2026 (`CC0-1.0`) and PaySim (`CC BY-SA 4.0`), SHA-pinned, independently generated synthetic/simulator datasets: not real customer records.
> - Full list: [docs/HONESTY.md](docs/HONESTY.md).

## Results: shared memory vs stateless baseline

| Metric | Stateless / static baseline | Shared memory (this repo) |
|---|---:|---:|
| ATOs stopped before payout | 12.00 / 12 | **12.00 / 12** |
| Dollars protected (synthetic) | \$143,096.18 | **\$143,096.18** |
| False blocks | 0.00 | **0.00** |
| Lead steps (median) | 65.01 (Arm A) / 50.72 (Arm B) | **8.08** (Arm C) |
| Temporal V2 intercept lead | 23.42 (Arm B) | **11.40** (`12.02` steps earlier) |
| Revoke-memory result (`R3`/`R4`) | 0.00 / 3.00 (`memory OFF`) | **3.00 / 3.00** → **0 / 3** when revoked |

See [docs/METRICS.md](docs/METRICS.md) (50-seed legacy 3-arm benchmark), [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md) (`R1–R4` temporal causal proof), and [docs/EXTERNAL-VALIDATION.md](docs/EXTERNAL-VALIDATION.md) (CC2026, PaySim, OpenPhish).

![Benchmark Explorer tab comparing stateless, vector-only, and shared-memory arms](docs/screenshots/benchmark.png)

## Architecture

```text
  events stream (login / device / support / txn / promo)
         |
         v
  [ channel agents ] ---> [ EGAP 7-check gate ] ---> [ signals datapack ]
                                                             |
                                                             v
  [ BPV patterns datapack ] <--- [ learning gate ] <--- [ Lead Investigator ]
         |                                                   |
         +--------------> [ Q6 / rings SQL ] ----------> [ trace card + explain ]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design and scalability measurements.

## 3-Command Quickstart

```bash
./setup.sh                                                      # bootstrap Postgres, venv, seed 7, scenarios, dist/
./verify_all.sh                                                 # full 12-step verification (lint, tests, E2E, matrix, axe, LHCI, sessions, smoke, bandit)
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000      # Control Room at http://localhost:8000
```

Zero external credentials required: defaults run offline with `MEKO_MODE=local` and `LLM_MODE=off`.  
Every command above is exercised by CI on every push.

## Quality gates & scoreboard

- **Quality Gates:** Lighthouse **1.00** Performance / **1.00** Accessibility / **0.96** Best Practices / **0.90** SEO (`CLS=0`) · axe-core **0 critical / 0 serious** across all 6 tabs · zero external runtime requests · **OSSF Scorecard:** **`6.0 / 10`** ([out/scores/scorecard_summary.json](out/scores/scorecard_summary.json)) · **Full Scoreboard:** [docs/SCOREBOARD.md](docs/SCOREBOARD.md).

## Documentation

![ATO Watchtower social preview card](docs/assets/og-card.png)

- [Video Script (≤4:30 + 60s Cut)](docs/VIDEO-SCRIPT.md)
- [Demo Script & Nine-Question Board](docs/DEMO_SCRIPT.md)
- [Demo Contingency (Offline Fallback)](docs/DEMO-CONTINGENCY.md)
- [Submission Write-Up](docs/SUBMISSION.md) · [Form Copy Pack](docs/SUBMISSION-COPY.md)
- [Challenge-03 Objective Mapping](docs/CHALLENGE-CONTEXTCON-03.md)
- [Presentation Deck (Story Order)](docs/PRESENTATION.md)
- [External Validation (CC2026, PaySim, OpenPhish)](docs/EXTERNAL-VALIDATION.md)
- [Learning Loop (Feedback, Gate, Reuse & Drift)](docs/LEARNING_LOOP.md)
- [Temporal Evaluation (Sessionized Benchmark)](docs/TEMPORAL_EVALUATION.md)
- [Benchmark Metrics (3-Arm 50-Seed)](docs/METRICS.md)
- [Benchmark Protocol](docs/BENCHMARK-PROTOCOL.md)
- [Token & Relevance Metrics](docs/TOKEN-RELEVANCE-METRICS.md)
- [Trace Walkthroughs (2-minute judge test)](docs/TRACE-WALKTHROUGHS.md)
- [Meko Setup](docs/MEKO-SETUP.md) · [Meko Usage Matrix (7 primitives)](docs/MEKO-USAGE.md) · [MCP Client Walkthrough](docs/MCP-CLIENT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Scoreboard](docs/SCOREBOARD.md) · [OSBP Evidence Pack](docs/OSBP-EVIDENCE.md)
- [Honesty & Platform Limits](docs/HONESTY.md)
- [Dataset & Feed Licenses](DATASET-LICENSES.md)
- [Playbooks](docs/playbooks/ato-playbook.md)

## License
Apache-2.0: see [LICENSE](LICENSE).
