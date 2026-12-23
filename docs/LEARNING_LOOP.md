# Learning Loop: Feedback, Governance, Reuse & Drift

> SYNTHETIC: scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Lifecycle
1. **Detect & Trace:** Five deterministic agents emit EGAP-verified signals into the `signals` datapack, and Lead Investigator adjudicates using SQL Q1–Q6 and live patterns in the `patterns` datapack.
2. **Feedback Ingestion (`src/watchtower/feedback.py`):** Confirmed outcomes enter the `feedback` table via two sanctioned channels:
   - Simulated analyst confirmation in the benchmark harness (`source='ground_truth'`, `actor='harness'`).
   - Interactive analyst endpoint `POST /api/feedback` (`source='analyst'`).
   - Anti-forgery checks forbid agent actors from self-confirming, reject nonexistent `decision_id`/`event_id`, enforce outcome↔strength consistency (`confirmed_*` ⇒ `strong`, `step_up_*` ⇒ `weak`), and reject duplicates.
3. **Candidate Proposal (`src/watchtower/learning.py`):** When strong feedback confirms an attack (`feedback_trigger_min_strong = 1`) or contradicts a live pattern (`fp_trigger_count = 2`), an agent proposes a `learning_candidates` row (`NEW_PATTERN` or `PATTERN_REFINEMENT`). *Benchmark note:* in the sessionized harness, candidate text is assembled deterministically from the confirmed attack's own cited evidence events (`event_type` and `payload_text`) rather than an LLM. Proposals fire once per variant transition (`V1`, `V3`) for reproducibility while the gate, binding, promotion, recall, and reuse remain strictly under test.
4. **Learning Gate:** Checks in order: (1) ≥1 strong or ≥2 distinct weak feedbacks, (2) no forged/agent-authored feedback, (3) citation format + SQL existence, (4) PII regex filter, (5) duplicate text hash. Rejections write a tombstone (`GATE_DENY` or `PRIVACY_FILTER`) and `candidate_reject` lineage row.
5. **Approval Binding & Promotion:** Approved candidates bind an `approvals` row (`trace_id` + `sha256(canonical_json(request))`) and promote into the `patterns` datapack via `bpv.promote()` (or `bpv.supersede()` for refinements).
6. **Cross-Agent Reuse:** Subsequent sessions recall live patterns via Q6 and cite `pattern:pat_*` even when the triggering channel differs from the originating agent.
7. **Drift Monitoring (`src/watchtower/drift.py`):** Compares consecutive session feature windows using both **PSI** (`psi_threshold = 0.2`) and two-sample **KS** (`ks_stat_threshold = 0.25`) over `login_fail_rate`, `distinct_devices_per_account`, `geo_entropy`, `support_contact_share`, `small_txn_rate`, and `reset_rate`.

## Drift Taxonomy Honesty Note
- **Implemented:** *Data drift* (feature distribution shift via PSI/KS) and *memory staleness* (divergence of a pattern's origin session from the current session, or repeated FP feedback).
- **Out of scope / proxy only:** *Concept drift* and *label drift* are only inferred via feedback proxies (since production ground-truth labels arrive delayed). *Retrieval drift* is mitigated structurally by SQL Q6 liveness authority rather than embedding-space monitoring.
- **Memory shortfall as a first-class outcome:** When an event matches zero shared signals and zero live patterns, Arm C logs `memory_search(hits=0, shortfall=true)` and displays a neutral `NO MEMORY HIT` badge (anti-cherry-picking: the system reports its own empty-handed moments).

## Architecture Flow
```svg
<svg viewBox="0 0 760 110" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Feedback to governed learning loop">
  <rect x="10" y="25" width="110" height="50" rx="6" fill="#1e293b" stroke="#38bdf8"/>
  <text x="65" y="55" text-anchor="middle" fill="#f1f5f9" font-size="12">Feedback</text>
  <rect x="160" y="25" width="120" height="50" rx="6" fill="#1e293b" stroke="#38bdf8"/>
  <text x="220" y="55" text-anchor="middle" fill="#f1f5f9" font-size="12">Candidate</text>
  <rect x="320" y="25" width="110" height="50" rx="6" fill="#172554" stroke="#f59e0b"/>
  <text x="375" y="55" text-anchor="middle" fill="#f1f5f9" font-size="12">Gate + Bind</text>
  <rect x="470" y="25" width="120" height="50" rx="6" fill="#052e16" stroke="#22c55e"/>
  <text x="530" y="55" text-anchor="middle" fill="#f1f5f9" font-size="12">BPV Promote</text>
  <rect x="630" y="25" width="120" height="50" rx="6" fill="#1e293b" stroke="#22c55e"/>
  <text x="690" y="55" text-anchor="middle" fill="#f1f5f9" font-size="12">Reuse + Drift</text>
</svg>
```
