# ATO Watchtower

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection)

When someone tries to take over a customer's account, they rarely do it in one obvious step — they fail a few logins, add a new device, ask support for a reset, and then try to cash out. ATO Watchtower puts five focused software helpers on the case that share notes, remember past attacks that humans confirmed, and explain every single warning in plain English so an analyst can check it in two minutes. It is tested on controlled experiments with repeatable numbers and honest disclaimers about what it cannot see or guarantee.

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

**Live Control Room (GitHub Pages):** https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/

![ATO Watchtower Learning Loop](docs/screenshots/learning.png)

### Headline results (plain language)
- **"Stopped 3 of 3 follow-up attacks before the attacker could confirm — using only what it learned from the first attack."** *(R2)*
- **"Erase what it learned → stops 0 of 3. The improvement provably comes from memory, not luck."** *(R3/R4)*
- **"Over 50 seeds: 12 of 12 ATOs stopped, 0 false blocks, $143,096.18 protected."** *(median 8.08 vs 65.01 steps earlier than stateless baseline)*
- **"2,200 times it reused a past lesson instead of rediscovering it."** *(100 promoted patterns, 50-seed session sweep)*

*What this means:* Shared, verified memory catches multi-step takeovers earlier without blocking legitimate users — and removing that memory drops follow-up interception straight to zero.

## 3-Command Quickstart

```bash
./setup.sh                                                      # bootstrap Postgres, venv, seed 7, scenarios, dist/
./verify_all.sh                                                 # full 12-step verification (lint, tests, E2E, matrix, axe, LHCI, sessions, smoke, bandit)
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000      # Control Room at http://localhost:8000
```

Zero external credentials required: defaults run offline with `MEKO_MODE=local` and `LLM_MODE=off`.

## Highlights
- **Legacy 3-Arm Benchmark (50 seeds):** Arm C stops **12.00 / 12** planted ATOs, protects **\$143,096.18**, **0.00 false blocks**, **`lead_steps_median = 8.08`** (vs Arm A `65.01`, Arm B `50.72`). See [docs/METRICS.md](docs/METRICS.md).
- **Temporal Adaptive Benchmark (50 seeds):** Arm C intercepts V2 attacks before confirm using feedback-learned patterns, **12.02 steps earlier** than static Arm B (`11.40` vs `23.42`), and revoking the learned pattern reverts interception back to **0**. See [docs/TEMPORAL_EVALUATION.md](docs/TEMPORAL_EVALUATION.md).
- **External Dataset Validation & Threat Intel:** Independently generated published datasets (**CC2026** CC0 & **PaySim** CC BY-SA 4.0) with SHA-256 verification and balance-leakage exclusion, plus **OpenPhish Community Feed** (`300` fetched, `299` accepted, `1` rejected by EGAP `PII_FILTER`; non-commercial research, no redistribution). See [docs/EXTERNAL-VALIDATION.md](docs/EXTERNAL-VALIDATION.md).
- **Quality Gates:** Lighthouse **1.00** Performance / **1.00** Accessibility / **0.96** Best Practices / **0.90** SEO (phase-4 `CLS=0`; phase-3: `0.85`, phase-2: `1.00`) · axe-core **0 critical / 0 serious** across all 6 tabs · zero external runtime requests · **Full Scoreboard:** [docs/SCOREBOARD.md](docs/SCOREBOARD.md).
- **Scalability (measured, SQLite local-dev):** `50,000` synthetic events ingested at **`13,682.4` events/sec**, `2,000`-event Arm C window adjudicated at **`1,063.6` decisions/sec**, `1,000` warm `memory_search` calls at **`5.077` ms avg / `6.835` ms p95**. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#scalability-measured).

## Five Core Governance Modules
1. **EGAP (`src/watchtower/egap.py`)** — 7-step evidence-gated anti-poisoning before any write enters the `signals` datapack.
2. **BPV (`src/watchtower/bpv.py`)** — bitemporal pattern validity (`valid_from` / `valid_to` / `superseded_by`) mirrored in SQL and memory text headers, with point-in-time queries.
3. **Two-Layer Memory & Discard Audit (`src/watchtower/tombstones.py`)** — Layer-0 immutable case conversations + lineage; Layer-1 governed signals/patterns; tombstones with full payload and re-gated restore.
4. **Revocation & Loopjacking Defense (`src/watchtower/revocation.py`)** — serve-time revocation filter and cryptographically bound HITL approvals (`trace_id` + `sha256(canonical_json(request))`).
5. **Two-Datapack Topology (`src/watchtower/access.py`)** — `signals` vs `patterns` datapacks enforced per role (`billing_agent` denied access to `patterns`).

## Documentation & Nine-Question Links
- [Video Script (≤4:30 + 60s Cut)](docs/VIDEO-SCRIPT.md)
- [Demo Script & Nine-Question Board](docs/DEMO_SCRIPT.md)
- [Presentation Deck (Story Order)](docs/PRESENTATION.md)
- [External Validation (CC2026 & PaySim)](docs/EXTERNAL-VALIDATION.md)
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
