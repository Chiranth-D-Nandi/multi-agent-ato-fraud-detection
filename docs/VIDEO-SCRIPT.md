# Video Script — ATO Watchtower (≤ 4:30 + 60-Second Cut)

> **Skim Acceptance Rule:** Someone who reads **only Slide 1** of [PRESENTATION.md](PRESENTATION.md) and the **README lede** must immediately be able to answer three questions: **(1) What does it do?** **(2) How do you know it works?** **(3) What does it not claim?** Those three answers are the three opening bullets.

---

## Full Submission Cut (4:15 total, 15s buffer under 4:30)

### 0:00–0:15 · Act 1 — The Hook (One Decision in Plain Words)
- **Screen:** Open `https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/#traces`, highlight one `BLOCK` trace card.
- **Voice-over:** *"This is one decision the system made, and why — in plain words. We blocked a payout attempt because three separate agents saw trouble on the same account: failed logins, a brand-new device, and a password reset request. Every single piece of evidence is one click away."*

### 0:15–0:55 · Act 2 — Fast-Burn Attack + SQL Fraud Ring
- **Screen:** Switch to `#replay` → **S1: Fast-burn ATO**. Step through timeline, click `ring:dev_0042` chip to open drawer showing 5 linked accounts.
- **Voice-over:** *"Account takeover doesn't happen in one step — attackers leave a trail across channels. Watch how Login, Device, Support, and Transaction agents share signals in real time. And when I click this ring chip, a plain SQL query shows five accounts sharing the exact same device in seven days — no black-box graph neural network required."*

### 0:55–1:45 · Act 3 — The Learning Moment (Yesterday's Attack Stops Today's)
- **Screen:** Switch to `#learning`. Show `feedback_ingest` → `candidate_propose` → `candidate_approve` (`pat_7_001`). Then show `TEMPORAL_EVALUATION.md` table.
- **Voice-over:** *"Here's what makes this a learning system, not just a static rule engine. After Session 1's attack is confirmed as fraud, the agent proposes a new pattern backed by exact event citations and analyst feedback. An approval-bound gate promotes it to the shared patterns datapack. In Sessions 3 and 4, a patient, sub-threshold attack tries to sneak under our base rules — and our agents stop **3 out of 3** before the attacker can even confirm the reset, reusing that lesson **2,200 times** across 50 seeds."*

### 1:45–2:30 · Act 4 — The Money Shot (Forget-Proof: R3 & R4 Ablation)
- **Screen:** Show terminal or `TEMPORAL_EVALUATION.md` R3/R4 table (`memory ON: 3.00/3.00` vs `memory OFF / revoked: 0.00/3.00`).
- **Voice-over:** *"How do we know the improvement comes from memory and not lucky rules? We run two ablations. First, revoke the learned pattern mid-stream — interception drops straight from **3 out of 3 to 0 out of 3**. Second, turn off shared memory and run SQL checks alone — again, **0 out of 3**. Erase what it learned, and it stops zero."*

### 2:30–3:05 · Act 5 — Honesty Beat (`NO MEMORY HIT` + Poisoning Defense)
- **Screen:** Switch to `#replay` → **S3: Poisoning refusal**, then show a trace card with the neutral **`NO MEMORY HIT`** badge.
- **Voice-over:** *"Real security systems also need to know when they're being lied to — and when they don't know. In Scenario 3, our gate refuses forged event IDs, mismatched event types, and PII before they can poison shared memory. And when an event has no relevant signals or patterns, it doesn't bluff — it stamps a neutral **NO MEMORY HIT** badge right on the trace card."*

### 3:05–3:45 · Act 6 — External Data & Drift Check
- **Screen:** Show `docs/EXTERNAL-VALIDATION.md` (CC0 2026 ATO dataset + PaySim mule-hub rings + PaySim temporal drift shift) and `#benchmark`.
- **Voice-over:** *"To prove we're not just grading our own homework, we also tested against two independent published datasets — CC2026 and PaySim — with SHA-256 verification and strict leakage controls, dropping PaySim's balance columns that leak fraud labels. Over 50 controlled seeds, our system stops **12 of 12** ATOs with **0 false blocks**, protecting **$143,096.18** per stream."*

### 3:45–4:15 · Act 7 — Close
- **Screen:** Show live GitHub Pages URL + GitHub repo + `README.md` highlights.
- **Voice-over:** *"You can explore every scenario, trace card, and ring right now at the live Control Room link on GitHub Pages — zero backend needed. Every single number in our documentation is pinned by an automated test. Open-source, Apache-2.0, and ready to inspect."*

---

## 60-Second People's Choice Cut

- **0:00–0:10 (Hook):** *"This is one decision our fraud system made, and why — in plain words."* (Show `BLOCK` trace card with clickable chips.)
- **0:10–0:25 (Learn & Reuse):** *"Five specialized agents share governed memory. After feedback on yesterday's attack, they promote a verified pattern and stop **3 of 3** follow-up attacks before confirm — reusing past lessons **2,200 times** across 50 seeds."* (Show `#learning` tab.)
- **0:25–0:40 (Forget-Proof):** *"Erase what it learned, and interception drops from **3 of 3 to 0 of 3**. That proves the gain comes from memory, not luck."* (Show R3/R4 table.)
- **0:40–0:50 (Honesty + Rings):** *"It blocks poisoned memory writes, shows **`NO MEMORY HIT`** when it knows nothing, and exposes 5-account fraud rings with one click of SQL."* (Show `ring:dev_0042` drawer + `NO MEMORY HIT` badge.)
- **0:50–1:00 (Close):** *"Live demo on GitHub Pages, Apache-2.0 repo, and every number in our docs is pinned by an automated test."* (Show live URL + repo.)
