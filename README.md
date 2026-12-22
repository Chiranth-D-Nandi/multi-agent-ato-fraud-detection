# ATO Watchtower

**Multi-agent account takeover detection with governed shared memory, feedback-driven learning, and PostgreSQL-in-context** (ContextCon Theme 03 · Apache-2.0)

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

**Live Control Room (GitHub Pages):** https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/  
*(Enable in repo **Settings → Pages → Source: GitHub Actions** and re-run the Pages workflow.)*

![ATO Watchtower Learning Loop](docs/screenshots/learning.png)

## 3-Command Quickstart

```bash
./setup.sh                                                      # bootstrap Postgres, venv, seed 7, scenarios, dist/
./verify_all.sh                                                 # full 11-step verification (lint, tests, E2E, axe, LHCI, sessions, smoke)
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000      # Control Room at http://localhost:8000
```

Zero external credentials required: defaults run offline with `MEKO_MODE=local` and `LLM_MODE=off`.

## Highlights
- **Legacy 3-Arm Benchmark (50 seeds):** Arm C stops **12.00 / 12** planted ATOs, protects **\$143,096.18**, **0.00 false blocks**, **`lead_steps_median = 8.08`** (vs Arm A `65.01`, Arm B `50.72`). See [docs/METRICS.md](docs/METRICS.md).
- **Temporal Adaptive Benchmark (Sessionized):** Causal proof **R1 → R2 → R3** — Arm C intercepts V2 attacks before confirm using feedback-learned patterns, **12.02 steps earlier** than static Arm B (`11.40` vs `23.42`), and revoking the learned pattern reverts interception back to **0**. See [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md).
- **Quality Gates:** Lighthouse **1.00** Performance / **1.00** Accessibility / **0.96** Best Practices / **0.90** SEO (phase-4 `CLS=0`; phase-3: `0.85`, phase-2: `1.00`) · axe-core **0 critical / 0 serious** across all 6 tabs · zero external runtime requests.
- **Scalability (measured, SQLite local-dev):** `50,000` synthetic events ingested at **`13,682.4` events/sec**, `2,000`-event Arm C window adjudicated at **`1,063.6` decisions/sec**, `1,000` warm `memory_search` calls at **`5.077` ms avg / `6.835` ms p95**. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#scalability-measured).

## Five Core Governance Modules
1. **EGAP (`src/watchtower/egap.py`)** — 7-step evidence-gated anti-poisoning before any write enters the `signals` datapack.
2. **BPV (`src/watchtower/bpv.py`)** — bitemporal pattern validity (`valid_from` / `valid_to` / `superseded_by`) mirrored in SQL and memory text headers, with point-in-time queries.
3. **Two-Layer Memory & Discard Audit (`src/watchtower/tombstones.py`)** — Layer-0 immutable case conversations + lineage; Layer-1 governed signals/patterns; tombstones with full payload and re-gated restore.
4. **Revocation & Loopjacking Defense (`src/watchtower/revocation.py`)** — serve-time revocation filter and cryptographically bound HITL approvals (`trace_id` + `sha256(canonical_json(request))`).
5. **Two-Datapack Topology (`src/watchtower/access.py`)** — `signals` vs `patterns` datapacks enforced per role (`billing_agent` denied access to `patterns`).

## Documentation & Nine-Question Links
- [Demo Script & Nine-Question Board](docs/DEMO_SCRIPT.md)
- [Presentation Deck (8 Slides)](docs/PRESENTATION.md)
- [Learning Loop (Feedback, Gate, Reuse & Drift)](docs/LEARNING_LOOP.md)
- [Temporal Evaluation (Sessionized Benchmark)](docs/TEMPORAL_EVALUATION.md)
- [Benchmark Metrics (3-Arm 50-Seed)](docs/METRICS.md)
- [Benchmark Protocol](docs/BENCHMARK-PROTOCOL.md)
- [Token & Relevance Metrics](docs/TOKEN-RELEVANCE-METRICS.md)
- [Trace Walkthroughs (2-minute judge test)](docs/TRACE-WALKTHROUGHS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Meko Usage Matrix (7 primitives + screenshots)](docs/MEKO-USAGE.md)
- [Honesty & Platform Limits](docs/HONESTY.md)
- [Playbooks](docs/playbooks/ato-playbook.md)

## License
Apache-2.0 — see [LICENSE](LICENSE).
