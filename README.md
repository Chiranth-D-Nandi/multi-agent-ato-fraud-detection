# ATO Watchtower

**Multi-agent account takeover detection with governed shared memory & PostgreSQL-in-context** (ContextCon Theme 03 · Apache-2.0)

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## 3-Command Quickstart

```bash
./setup.sh                                                      # bootstrap Postgres, venv, seed 7, scenarios, dist/
./verify_all.sh                                                 # full clean-room verification (lint, tests, E2E, axe, LHCI)
uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000      # Control Room at http://localhost:8000
```

Zero external credentials required: defaults run offline with `MEKO_MODE=local` and `LLM_MODE=off`.

## What Makes ATO Watchtower Different
1. **EGAP (`src/watchtower/egap.py`)** — 7-step evidence-gated anti-poisoning before any write enters the `signals` datapack.
2. **BPV (`src/watchtower/bpv.py`)** — bitemporal pattern validity (`valid_from` / `valid_to` / `superseded_by`) mirrored in SQL and memory text headers, with point-in-time queries.
3. **Two-Layer Memory & Discard Audit (`src/watchtower/tombstones.py`)** — Layer-0 immutable case conversations + lineage; Layer-1 governed signals/patterns; tombstones with full payload and re-gated restore.
4. **Revocation & Loopjacking Defense (`src/watchtower/revocation.py`)** — serve-time revocation filter and cryptographically bound HITL approvals (`trace_id` + `sha256(canonical_json(request))`).
5. **Two-Datapack Topology (`src/watchtower/access.py`)** — `signals` vs `patterns` datapacks enforced per role (`billing_agent` denied access to `patterns`).

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Meko Usage Matrix (7 primitives + workarounds)](docs/MEKO-USAGE.md)
- [Benchmark Metrics (generated from harness)](docs/METRICS.md)
- [Benchmark Protocol](docs/BENCHMARK-PROTOCOL.md)
- [Trace Walkthroughs (2-minute judge test)](docs/TRACE-WALKTHROUGHS.md)
- [Honesty & Platform Limits](docs/HONESTY.md)
- [Playbooks](docs/playbooks/ato-playbook.md)
- [Learning Loop (Feedback, Gate, Reuse & Drift)](docs/LEARNING_LOOP.md)
- [Temporal Evaluation (Sessionized Benchmark)](docs/TEMPORAL_EVALUATION.md)
- [Demo Script & Nine-Question Board](docs/DEMO_SCRIPT.md)

## License
Apache-2.0 — see [LICENSE](LICENSE).
