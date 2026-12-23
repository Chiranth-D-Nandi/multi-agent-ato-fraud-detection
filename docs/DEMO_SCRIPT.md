# Demo Script — ATO Watchtower (≤4 Minutes, 8 Acts)

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Nine-Question Board (Grand Prize Rubric Mapping)
| Question | Clickable Artifact / Evidence |
|---|---|
| What did it learn? | `out/sessions/learning_events.jsonl` (`candidate_approve` rows with `pattern_id` & body) |
| Which agent proposed it? | `out/sessions/learning_events.jsonl` (`proposed_by`: `login_agent` for V1, `support_agent` for V3) |
| What evidence backed it? | `out/sessions/learning_events.jsonl` (`evidence_event_ids` + `feedback_ids`) |
| How did other agents discover it? | `src/watchtower/bpv.py` (SQL Q6 `q6_patterns_current.sql` over `patterns` datapack) |
| How did they apply it? | `src/watchtower/agents/investigator.py` (keyword overlap match on active signal blob) |
| Did detection improve? | `docs/TEMPORAL_EVALUATION.md` (Arm C vs Arm B V2 interception before confirm) |
| What happened when outdated? | `src/watchtower/scenarios/s4.py` + `src/watchtower/scenarios/s8.py` (BPV supersession & tombstones) |
| How did feedback change it? | `tests/test_adaptive_improvement.py` (`R2` adaptive gain & `R3` ablation revert to 0) |
| Improvement across sessions? | `out/sessions/summary_sessions.json` + Control Room **Learning** & **Benchmark → Sessions** tabs |

## 8-Act Demo Flow
1. **Act 1 — Ignorant baseline (R1):** Run `pytest -q tests/test_sessions.py::test_v2_base_undetectable` — un-adapted Arm C misses patient sub-threshold V2 attacks before confirm.
2. **Act 2 — V1 Attack (S1) + SQL Fraud Ring:** Open Control Room `#replay` → S1: fast-burn ATO blocked before payout across login, device, support, and transaction channels; click a `ring:dev_0042` chip to inspect the 5 linked accounts in 7 days (explainable SQL `GROUP BY/HAVING`, not graph-ML).
3. **Act 3 — Feedback → Candidate → Approved Pattern:** Open `#learning`: inspect `feedback_ingest` → `candidate_propose` → `candidate_approve` (`pat_7_001`) with evidence citations and approval binding.
4. **Act 4 — Cross-Agent Reuse (S7):** Run `pytest -q tests/test_adaptive_improvement.py::test_s7_and_s8_scenarios` — pattern learned from V1 intercepts V2 attacks before confirm in sessions 3–4 while un-adapted Arm B intercepts 0.
5. **Act 5 — Attacker Shifts (Drift Alert):** Open `#benchmark` → **Sessions**: drift marker highlights session 2→3 transition (PSI/KS on `support_contact_share`).
6. **Act 6 — Feedback Refines / Supersedes (S8):** Two `confirmed_benign` feedbacks trigger `PATTERN_REFINEMENT` → `bpv.supersede` removes old pattern from live Q6 and leaves a `SUPERSEDED` tombstone.
7. **Act 7 — Before vs After (Lead-Steps + Ablation R3):** Show `docs/TEMPORAL_EVALUATION.md` adaptive-gain table (Arm C V2 lead-steps vs Arm B, plus Δ vs Arm B) and `test_ablation_pattern_necessity_r3` reverting V2 interception to 0 when the learned pattern is revoked.
8. **Act 8 — Click-Through Lineage:** Open `#traces`, click `event:`, `sql:`, `memory:`, and `artifact:` chips, toggle **60-second version**.

## Offline Fallback Commands
```bash
python -m http.server -d dist 8080     # Zero-backend static replay (GitHub Pages parity)
pytest -q tests/test_adaptive_improvement.py tests/test_drift.py tests/test_sessions.py
```

## Act 3b — You Try It: Click Confirm, Watch a Pattern Get Born (F1 / F2 / F4)
- **Interactive closed loop (F1):** Under `uvicorn watchtower.web.main:app --port 8000`, click **Confirm fraud** or **False positive** on any decision card → real `POST /api/feedback` (anti-forgery rejections display verbatim). On the **Learning** tab, click **Refresh live loop** → **Propose pattern** → **Approve** → runs the real gate + `bpv.promote`.
- **Promo-abuse ring (F2 / S9):** Select **S9** in Replay → click `ring:WELCOME50 (5)` → inline SVG hub-and-spoke graph + `q9_promo_ring.sql` appear in the drawer (`acct_legit_promo` untouched).
- **Case timeline (F4):** Click any `acct:` chip on a decision card → kill-chain timeline drawer opens with a rule-generated summary (`LLM_MODE=off`).
