# ContextCon Challenge 03 — Objective Mapping ("Remember the Attacker")

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

Core causal evaluations run on **seeded synthetic streams (~2,000 events per seed stream)** where controlled planting enables exact ablations (`R1 → R4`). The **50,000-event** test in `out/perf/load_smoke.json` is a **separate scalability benchmark** (local SQLite), and **CC2026 / PaySim / OpenPhish** in [EXTERNAL-VALIDATION.md](EXTERNAL-VALIDATION.md) are **additive third-party / threat-intel checks** — never described as "real customer traffic."

| Challenge Objective | Implementation Path | Evidence File / Command | What a Judge Should Look At |
|---|---|---|---|
| **Share signals across agents** | `src/watchtower/agents/{login,device,support,transaction}.py`, `egap.py`, `access.py` | `python -m watchtower.scenarios --all` (`S1–S4`) | 4 channel agents write EGAP-verified signals to shared `signals` datapack |
| **Connect weak dots across channels** | `src/watchtower/agents/investigator.py`, `sql/queries/q1..q5*.sql`, `rings.py` (`q8_*`, `q9_promo_ring.sql`) | `out/scenarios.json` (`S1`, `S9`) | Composite multi-channel adjudication + explainable SQL device/IP/promo rings |
| **Remember past attacks & reuse** | `src/watchtower/feedback.py`, `learning.py`, `bpv.py`, `sql/queries/q6_patterns_at.sql` | `out/sessions/summary_sessions.json` (`S7`, `S8`) | `100` promoted patterns, `2,200` cross-agent reuse citations across 50 seeds |
| **Explain every decision in ≤ 2 min** | `src/watchtower/pipeline.py`, `scripts/explain_decision.py`, `static/app.js` | `docs/explanations/*.md`, `docs/TRACE-WALKTHROUGHS.md`, Control Room **Traces** tab | Plain-language summary, clickable `event:`/`sql:`/`memory:`/`ring:`/`acct:` chips, 60-second toggle |
| **Synthetic stream size (core ~2k)** | `src/watchtower/generator/events.py`, `generator/sessions.py` | `out/raw/results.csv`, `out/sessions/results_sessions.csv` | Seeded 2,000-event core streams (separate from 50,000-event scalability test) |
| **Planted takeovers (fast-burn & patient V2)** | `generator/events.py` (`12` ATOs/seed), `generator/sessions.py` (`V1/V2/V3`) | `out/summary.json`, `out/sessions/summary_sessions.json` | `12.00/12` stopped before payout; V2 sub-threshold attacks (`≤4` fails, no new device/geo) |
| **Before / after learning metrics** | `src/watchtower/harness/sessions.py` | `docs/TEMPORAL_EVALUATION.md`, `out/sessions/summary_sessions.json` | `R1` un-adapted `0/3` → `R2` learned `3/3`; lead steps `11.40` vs Arm B `23.42` (`Δ -12.02`) |
| **Revoke-memory ablation (causal proof)** | `src/watchtower/revocation.py`, `tests/test_adaptive_improvement.py` | `out/sessions/ablation_postgres_only.json` (`R3`, `R4`) | Revoke learned pattern → **`0/3`**; Postgres-only (`memory OFF`) → **`0.00/3.00`** |
| **Traces for ≥ 3 decisions** | `dist/data/replay.json`, `docs/explanations/` | Control Room **Traces** tab (`5` cards on S1, `7` on S2, `3` on S3) | Clickable evidence drawers + 3 generated markdown reports under `docs/explanations/` |
| **Compare vs agents without shared memory** | `src/watchtower/harness/report.py` (`Arm A` stateless, `Arm B` vector-only, `Arm C` full Watchtower) | `out/summary.json`, `docs/METRICS.md` | Lead steps median: Arm C **`8.08`** vs Arm B `50.72` vs Arm A `65.01` (`false_blocks=0.00`) |
