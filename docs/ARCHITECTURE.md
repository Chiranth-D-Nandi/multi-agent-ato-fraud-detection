# ATO Watchtower: Architecture

## Overview
ATO Watchtower is a deterministic multi-agent account takeover (ATO) detection system built around governed shared memory and PostgreSQL-in-context velocity/entity queries.

## Five-Agent Topology (Code Decides Persistence)
| Agent | Channel | Owns SQL Checks | Emits via EGAP |
|---|---|---|---|
| **Login Agent** | `login` | Q1 login velocity (10m fails ≥ 5) | `LOGIN_ANOMALY` |
| **Device Agent** | `device` | Q2 device fan-out (7d accounts ≥ 3), Q5 geo context | `DEVICE_ANOMALY`, `GEO_ANOMALY` |
| **Support Agent** | `support` | Q3 reset chain (1h resets + support keywords) | `SUPPORT_RISK` |
| **Transaction Agent** | `transaction` | Q4 txn velocity (30m small_txns ≥ 3) | `TXN_ANOMALY` |
| **Lead Investigator** | composite | Q6 live pattern recall + cross-channel adjudication | `allow` / `step_up` / `block` |

LLMs are **never** in the control flow. With `LLM_MODE=off` (default), narration uses deterministic templates (`NullLLM`).

## Five Core Governance Modules
1. **EGAP (`egap.py`)**: 7-step evidence-gated anti-poisoning before any write reaches `signals`.
2. **BPV (`bpv.py`)**: bitemporal pattern validity (`valid_from`, `valid_to`, `superseded_by`) mirrored in SQL and memory text headers; supports point-in-time queries (`q6_patterns_at.sql`).
3. **Two-Layer Memory & Discard Audit (`tombstones.py`)**: Layer-0 immutable case conversations + lineage; Layer-1 governed signals/patterns; every discard writes a tombstone with full payload and a restore path that **re-runs all EGAP checks**.
4. **Revocation & Loopjacking Defense (`revocation.py`)**: serve-time revocation filter + HITL approval binding (`trace_id` + `sha256(canonical_json(request))`).
5. **Two-Datapack Role Separation (`access.py`)**: `signals` and `patterns` are separate datapacks; `billing_agent` is denied access to `patterns` with plain-language refusal cards.

## Decisions Made Autonomously
- **`sql/schema.sql` duplicate PK fix:** PostgreSQL 16 forbids two `PRIMARY KEY` clauses on the same table (`events`). Kept `event_id TEXT PRIMARY KEY` and converted `(seed, seq)` to `UNIQUE (seed, seq)` to preserve exact semantics.
- **Offline SQLite fallback in `db.py`:** `sql/schema.sql` and `sql/queries/*.sql` remain canonical PostgreSQL 16 contracts (used automatically on CI and whenever Docker Postgres is reachable). When `DB_BACKEND=auto` and Postgres is unreachable, `db.py` initializes an equivalent SQLite schema so local tests, benchmarks, and replay builds run 100% offline.
- **Composite correlation window in Arm C:** While Q1–Q5 keep tight per-channel SQL windows (10m–60m), Lead Investigator correlates EGAP-verified signals over a 7-hour window so 6-hour slow-burn ATOs (Scenario S2) are reliably caught.
- **No external runtime dependencies:** Vanilla HTML/JS/CSS with inline SVG charts and zero CDN links, so `dist/` passes zero-external-request verification offline and on GitHub Pages.
- **Phase 2 learned-pattern adjudication (§4.3):** Extended Arm C so a live promoted pattern match with `n_agents >= 1` on `password_reset_request`, `password_reset_confirm`, or `payout_attempt` blocks immediately. Arm A/B code paths remain untouched, and legacy runs with zero promoted patterns are unaffected.
- **Phase 2 semantic overlap stripping:** `_keyword_overlap` in `investigator.py` strips only BPV metadata headers (`[P:...]`, `[valid_from=...]`, `[valid_to=...]`, `[superseded_by=...]`) and `[evt:...]` tags so Python list literals like `['password', 'reset']` in `SUPPORT_RISK` text remain visible to matching.
- **Phase 2 multi-channel evidence selection:** When proposing a V1 pattern in `harness/sessions.py`, the candidate cites one event per distinct channel (`login`, `device`, `support`) so cross-agent provenance is preserved.
- **Phase 3 SQL fraud rings (`src/watchtower/rings.py`):** Rings are SQL-explainable (`GROUP BY`/`HAVING` over device 7d and IP 24h co-occurrence in `q8_device_ring.sql` and `q8_ip_ring.sql`), not graph-ML: Postgres-in-context again. SQLite fallback mirrors `array_agg(DISTINCT ...)` with `group_concat(DISTINCT ...)`. Rings are attached strictly as **evidence** (never change `action`), keeping legacy benchmark outputs byte-stable.
- **Phase 3 honest memory shortfall:** When Arm C has zero correlated signals and zero matched patterns at adjudication time, it emits `memory_shortfall=True`, prefixes the summary with `NO MEMORY HIT -`, and logs a `memory_search` lineage row with `shortfall: true`.

## Scalability (measured)
> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic. Local-dev measurement only (`backend=sqlite`, `Python 3.13.5`, `Windows-11-10.0.26300-SP0`), **not** a production SLA claim.

Source of truth: `out/perf/load_smoke.json` (reproduce with `PYTHONPATH=src python scripts/load_smoke.py`).

| Phase | Workload | Elapsed (s) | Measured |
|---|---|---|---|
| **Ingest** | `50000` synthetic events (insert + index) | `3.654` | `13682.4` events/sec |
| **Adjudicate** | `2000` contiguous Arm C events (`partial: true`) | `1.88` | `1063.6` decisions/sec |
| **Memory Search** | `1000` calls (200 indexed memories, warm cache) |: | avg `5.077` ms / p95 `6.835` ms |

## Durable HITL Thread Persistence (`DurableHitlStore`)
- **Mechanism:** Interrupted `STEP_UP` workflows persist to a custom SQLite saver (`src/watchtower/web/durable_a2a.py`, default `data/hitl_checkpoints.db`) with two tables: `hitl_threads` (current thread status, `pending_verdict`, `final_verdict`, `reviewer_note`, serialized `state_json`) and `hitl_checkpoints` (ordered step snapshots: `sql_velocity` → `specialist_agents` → `hitl_interrupt` → optional `fork_resume`).
- **`thread_id` scheme:** Caller-supplied `thread_id` (capped to 250 chars) or generated `thr_{account}_{8-hex}`.
- **Restart & Time-Travel Semantics:** Every `interrupt_stepup`, `resume`, and `fork_thread` commits durably to SQLite. A fresh `DurableHitlStore` instance after process restart resumes paused threads identically (`test_durable_hitl_survives_restart`) and forks from any prior `checkpoint_id` via `POST /api/langgraph/fork/{thread_id}` without mutating the source thread.
- **Generator truth:** `generate(seed=7).n_events == 2000` events per seed (deterministic synthetic stream).
