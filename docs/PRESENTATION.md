# ATO Watchtower: Presentation Deck (Story Order)

> **ContextCon Theme 03: Agentic Fraud Detection ("Remember the Attacker")**  
> **SYNTHETIC**: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

---

## Slide 1: One Sentence + 3-Bullet Skim
**One sentence:** ATO Watchtower connects weak warning signs across login, device, support, and payment agents using governed shared memory so account takeovers are stopped early and every decision can be explained in under 2 minutes.

- **What it does:** Five agents share verified signals, learn confirmed attack patterns through a gate, and explain every block, step-up, allow, or ring in plain language.
- **How we know it works:** Controlled 50-seed experiments plus causal ablations (revoke learned memory → **0/3** follow-up attacks stopped vs **3/3** with memory ON) and independent dataset checks.
- **What it does not claim:** Not real production traffic, not calibrated probabilities, and not a black-box LLM making security decisions (`LLM_MODE=off` by default).

---

## Slide 2: One Decision in Plain Words (Trace UX)
- **Header:** Decision ID + action chip (`ALLOW` / `STEP_UP` / `BLOCK` / `DENY`) + plain-language one-liner.
- **Evidence chips (clickable):** `event:`, `sql:`, `memory:`, `artifact:`, and **`ring:`** (5 linked accounts via explainable SQL).
- **60-second toggle:** Collapses every card to its top two claims for fast review.
- *What this means:* Any judge who has never seen the system can explain one decision in under 2 minutes.

---

## Slide 3: The Learning Loop (Feedback → Gate → Reuse)
- Confirmed outcomes enter via `feedback.py` (anti-forgery: no agent self-confirmation, valid IDs, strength consistency).
- Candidates pass an ordered learning gate before cryptographic approval binding and promotion into the `patterns` datapack.
- Subsequent sessions recall live patterns via SQL `Q6` and reuse them across different agent channels (**2,200** reuse citations across 50 seeds).
- *What this means:* Yesterday's confirmed attack directly informs today's defense: without letting bad or forged memories sneak in.

---

## Slide 4: Causal Proof (R1 → R2 → R3 → R4)
- **R1 (Before):** Un-adapted detection stops **0 of 3** patient sub-threshold V2 attacks before confirmation.
- **R2 (After learning):** Arm C stops **3 of 3** follow-up attacks before confirm *(how much earlier: mean 11.40 vs 23.42 lead steps, Δ -12.02 vs static Arm B)*.
- **R3 (Revoke ablation):** Erase the learned pattern mid-stream → stops **0 of 3**.
- **R4 (Postgres-only ablation, 10 seeds):** SQL checks with `memory OFF` stop **0.00 / 3.00** (`0` reuse citations, `1,998` `NO MEMORY HIT` shortfalls) vs **3.00 / 3.00** with `memory ON`.
- *What this means:* The improvement provably comes from governed shared memory, not lucky rules.

---

## Slide 5: Honesty, Poisoning Defense & Limitations
- **EGAP (7 checks):** Refuses forged event IDs, mismatched event types, stale timestamps, cross-account mixing, PII, and duplicates before storage.
- **`NO MEMORY HIT`:** When memory has nothing relevant, the card says so with a neutral badge and logs `shortfall: true`.
- **Two-datapack separation:** `signals` vs `patterns` enforced per role (`billing_agent` denied `patterns`).
- **Disclosures:** Benchmark feedback is simulated from ground truth (`source=ground_truth`); candidate text derives from cited events; background shift in sessions is intentional for drift testing.
- *What this means:* The system refuses to bluff, refuses poisoned memories, and documents every boundary.

---

## Slide 6: Competitive Landscape (Snapshot as of 23 Dec 2026)
- **Stale ring-focused peers:** No recent learning-loop commits; we ship both explainable SQL rings (`q8_device_ring`, `q8_ip_ring`) **and** measured learning.
- **Adaptive peer:** Explicitly notes *"We did not run a Postgres-only ablation"*: we ship **R4** (`memory OFF: 0.00/3.00` vs `memory ON: 3.00/3.00`). (Snapshot re-checked 23 Dec 2026.)
- **Heuristic feedback peer:** Uses weight-decay without multi-seed sweeps: we ship **50-seed** sweeps with bootstrap 95% CIs.
- **Demo readiness:** Live GitHub Pages Control Room + committed evidence logs + full spoken video script.

---

## Slide 7: Headline Results (Outcome-First)
- **Over 50 seeds:** **12 of 12** ATOs stopped, **0 false blocks**, **$143,096.18** protected *(how much earlier: median 8.08 vs 65.01 steps vs stateless Arm A, 50.72 vs static Arm B)*.
- **Cross-agent reuse (50 seeds):** **100** promoted patterns, **2,200** reuse citations, **94,476** honest `NO MEMORY HIT` routine shortfalls.
- **Drift control (50 seeds):** Quiet on stationary sessions (`S1: 0.00`, `S2: 0.02`), spikes at the shift (`S3: 2.00`).
- **Quality Gates:** Lighthouse **1.00** Perf / **1.00** A11y / **0.96** Best Practices / **0.90** SEO (phase-4 `CLS=0`; phase-3: `0.85`, phase-2: `1.00`) · axe-core **0 critical / 0 serious** across all 6 tabs.
- *What this means:* Fast, explainable, and consistently better across 50 seeded trials without overblocking legitimate customers.

---

## Slide 8: Nine-Question Grand Prize Board
- Every question (what learned, which agent, evidence, discovery, application, improvement, outdated handling, feedback effect, session gain) maps to a clickable artifact in [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
- External validation (CC2026 + PaySim rings & drift): see [EXTERNAL-VALIDATION.md](EXTERNAL-VALIDATION.md).
- *What this means:* Zero hand-waving: every headline number is pinned by an automated test.
