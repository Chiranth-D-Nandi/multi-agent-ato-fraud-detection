# ATO Watchtower — Presentation Deck (8 Slides)

> **ContextCon Theme 03 — Agentic Fraud Detection ("Remember the Attacker")**  
> **SYNTHETIC** — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

---

## Slide 1 — Problem: Account Takeover Is a Multi-Channel Trail
- Attackers probe across login, device, support, and payment channels.
- Each signal looks harmless alone; fraud succeeds when detection agents don't share context.
- Regulators and analysts need a plain-language explanation of every decision within **2 minutes**.

## Slide 2 — Architecture: Five Agents + Two Datapacks + Postgres-in-Context
- **4 channel agents:** Login (`Q1`), Device (`Q2`/`Q5`), Support (`Q3`), Transaction (`Q4`).
- **Lead Investigator:** cross-channel correlation + `Q6` live pattern recall.
- **Two datapacks:** `signals` (channel agents read/write) vs `patterns` (Lead Investigator / gate write only; `billing_agent` denied).
- **Zero LLMs in control flow:** `LLM_MODE=off` by default; deterministic, auditable, Apache-2.0.

## Slide 3 — Governed Shared Memory (5 Differentiators)
1. **EGAP** — 7-check evidence-gated anti-poisoning (`NOT_FOUND`, `KIND_MISMATCH`, `TS_WINDOW`, `CROSS_FIELD`, `PII_FILTER`, `DUPLICATE`).
2. **BPV** — bitemporal pattern validity (`valid_from` / `valid_to` / `superseded_by`) + point-in-time queries.
3. **Two-Layer Memory & Discard Audit** — immutable Layer-0 case log + tombstones with re-gated restore.
4. **Revocation & Loopjacking Defense** — serve-time revocation filter + cryptographically bound HITL approvals.
5. **Datapack Role Separation** — `signals` vs `patterns` enforced at the adapter boundary.

## Slide 4 — Phase 2: Feedback Loop, Drift & Governed Learning
- Confirmed outcomes enter via `feedback.py` (anti-forgery: no agent self-confirmation, valid `decision_id`/`event_id`, strength consistency).
- Candidates pass an ordered learning gate before approval binding and `bpv.promote()`.
- Drift monitoring (`drift.py`) tracks **PSI** and **KS** over rolling sessions (`S1→S2` stationary: **0 alerts**; `S2→S3` shift detected cleanly).

## Slide 5 — Causal Proof: R1 → R2 → R3
- **R1 (Before):** Un-adapted Arm C misses patient sub-threshold V2 attacks before `password_reset_confirm`.
- **R2 (Learn & Reuse):** After feedback on Session 1's V1 attack, Arm C intercepts **3.00 / 3.00** V2 attacks before confirm (`11.40`, `-12.02` lead steps vs Arm B's `23.42`), while un-adapted Arm B intercepts **0.00 / 3.00**.
- **R3 (Ablation):** Revoking the learned pattern reverts Arm C V2 interception back to **0** — proving the gain comes strictly from learned memory.
- **R4 (Postgres-Only Ablation, 10 seeds):** Running SQL velocity checks with `memory OFF` yields **`0.00 / 3.00`** V2 interceptions, **`0`** reuse citations, and **`1,998`** `NO MEMORY HIT` shortfalls vs **`3.00 / 3.00`** and **`440`** reuse citations with `memory ON`.

## Slide 6 — Measured Results (Synthetic Seeded Streams)
- **Legacy 3-Arm (50 seeds):** Arm C stops **12.00/12**, protects **\$143,096.18**, **0.00 false blocks**, **`lead_steps_median = 8.08`** (vs Arm A `65.01`, Arm B `50.72`).
- **Temporal Adaptive (Sessionized Sweep):** See [TEMPORAL_EVALUATION.md](TEMPORAL_EVALUATION.md) for full tables, CIs, drift alerts, and cross-agent reuse totals.
- **Quality Gates:** Lighthouse **1.00** Perf / **1.00** A11y / **0.96** Best Practices / **0.90** SEO (phase-4 `CLS=0`; phase-3: `0.85`, phase-2: `1.00`) · axe-core **0 critical / 0 serious** across all 6 tabs.

## Slide 7 — Nine-Question Grand Prize Board
- Every question (what learned, which agent, evidence, discovery, application, improvement, outdated handling, feedback effect, session gain) maps to a clickable artifact in [DEMO_SCRIPT.md](DEMO_SCRIPT.md).

## Slide 8 — Honesty & Limitations
- 100% synthetic data (zero real PII; RFC 1918 / 5737 IPs only).
- Benchmark feedback is simulated from planted ground truth (`source=ground_truth`); interactive `POST /api/feedback` applies the same anti-forgery checks.
- Candidate text in the harness is deterministically derived from cited events' actual facts (`event_type` + `payload_text`).
- Background traffic intentionally shifts between S1–S2 and S3–S6 to test both stationary and shifted drift regimes.

---

## Slide 9 — Competitive Landscape (Public-Repo Scan, 22 Dec 2026)
- **Stale ring-focused peers:** No recent learning-loop commits; ATO Watchtower ships both explainable SQL rings (`q8_device_ring`, `q8_ip_ring`) **and** measured learning.
- **Adaptive peer:** Explicitly notes *"We did not run a Postgres-only ablation"* — we ship **R4** (`memory OFF: 0.00/3.00` vs `memory ON: 3.00/3.00`).
- **Heuristic feedback peer:** Uses weight-decay without multi-seed sweeps — we ship **50-seed** sweeps with bootstrap 95% CIs.
- **Demo readiness:** Live GitHub Pages Control Room + committed evidence logs + 8-act demo script.
