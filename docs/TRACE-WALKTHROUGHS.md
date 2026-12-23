# Decision Trace Walkthroughs (2-Minute Judge Test)

Each walkthrough is structured so a judge who has never seen the system can explain the decision in under 2 minutes.

---

## Walkthrough 1 — Scenario S1: Fast-Burn ATO Blocked Before Payout

- **Situation:** Within 14 minutes, an attacker executes a burst of failed logins on a victim account, attaches a new device, requests and confirms a password reset, contacts support claiming to be locked out, and initiates an express payout.
- **Decision:** `BLOCK` on `payout_attempt` (with earlier `STEP_UP` / `BLOCK` escalation before payout completes).
- **Plain-language why:** *"We BLOCK because composite risk across 3+ distinct agents (login, device, support, transaction) corroborated a takeover chain before the payout completed."*
- **Evidence chips:**
  1. `event:evt_7_*` — raw `login_fail` burst events (≥5 inside 10 minutes).
  2. `sql:q1_login_velocity` — SQL count confirming `fails_10m >= 5`.
  3. `memory:mem_*` — `LOGIN_ANOMALY` signal written through EGAP into the `signals` datapack.
  4. `sql:q3_reset_chain` — confirms `password_reset_confirm` with keyword hit in support contact.
  5. `artifact:card_dec_C_7_*` — immutable JSON decision card emitted to `patterns` datapack.

---

## Walkthrough 2 — Scenario S3: Poisoned Memory Write Refused by EGAP

- **Situation:** Three adversarial/poisoned writes attempt to enter the `signals` datapack: (1) a forged non-existent event ID `evt_99999_99999`, (2) a `LOGIN_ANOMALY` citing a `payout_attempt`, and (3) a `SUPPORT_RISK` containing an email address (`victim.user@example.com`).
- **Decision:** `DENY` on all 3 writes in Arm C (whereas unguarded Arm B accepts all 3).
- **Plain-language why:** *"We DENIED each poisoned memory write before storage because EGAP failed checks for `NOT_FOUND`, `KIND_MISMATCH`, and `PII_FILTER`."*
- **Evidence chips:**
  1. `event:evt_99999_99999` — SQL existence check returns 0 rows (`NOT_FOUND`).
  2. `gate_deny` lineage row — records exact refusal reason and payload SHA-256.
  3. `tombstone:tmb_*` — preserves full rejected payload for audit; restoring re-runs EGAP.
  4. `artifact:card_deny_*` — refusal trace card emitted for analyst review.

---

## Walkthrough 3 — Scenario S4: Bitemporal Pattern Supersession

- **Situation:** Pattern `pat_7_001` (early device-farm rule) is promoted at `t0+12h`. At `t0+36h`, richer evidence refines it into `pat_7_002`, which supersedes `pat_7_001`.
- **Decision:** Point-in-time query `as_of(+20h)` returns `pat_7_001` only; live Q6 query at `+40h` returns `pat_7_002` only.
- **Plain-language why:** *"We SUPERSEDED `pat_7_001` with `pat_7_002` using bitemporal SQL timestamps and `[P:...]` memory headers so historical queries remain accurate while live decisions never use stale rules."*
- **Evidence chips:**
  1. `sql:q6_patterns_at` — returns `pat_7_001` for `at = t0+20h`.
  2. `sql:q6_patterns_current` — returns `pat_7_002` for `ts = t0+40h`.
  3. `memory:pat_7_001` — header updated with `[superseded_by=pat_7_002]`.
  4. `tombstone:tmb_*` — `SUPERSEDED` tombstone recorded with full original text.

---

## Walkthrough 4 — How the System Got Better (Session 2 Missed → Session 3–4 Intercepted)

- **Situation:** Patient sub-threshold V2 attacks avoid failed-login bursts, new devices, and geo jumps, leaving only a single `SUPPORT_RISK` signal. Without learning (Arm B), they pass undetected before `password_reset_confirm`.
- **Decision:** `BLOCK` before `password_reset_confirm` in Arm C sessions 3–4.
- **Plain-language why:** *"We BLOCKED the V2 takeover early because a governed pattern learned from Session 1's confirmed V1 fraud matched the active `SUPPORT_RISK` signal — revoking that pattern reverts interception back to 0 (ablation R3)."*
- **Evidence chips:**
  1. `feedback:fb_7_00001` — strong `confirmed_fraud` feedback on Session 1's V1 attack.
  2. `candidate:lc_7_00001` — `NEW_PATTERN` candidate proposed by `login_agent` with multi-channel evidence (`login`, `device`, `support`).
  3. `pattern:pat_7_001` — promoted into `patterns` datapack after approval binding.
  4. `sql:q6_patterns_current` — recalled live in Sessions 3–4 to block V2 before confirm.

---

## Walkthrough 5 — When Memory Has Nothing to Say (`NO MEMORY HIT`)

- **Situation:** A routine event arrives on a fresh account with no prior correlated signals in `signals` and no matching live patterns in `patterns`.
- **Decision:** `ALLOW` with neutral `NO MEMORY HIT` chip.
- **Plain-language why:** *"NO MEMORY HIT — We ALLOW because no composite multi-channel takeover pattern detected. Memory shortfall: no shared signals or live patterns relevant here — decision rests on per-channel SQL checks or single-event rules."*
- **Evidence chips:**
  1. `NO MEMORY HIT` badge — neutral (not error-red), communicating an honest empty recall.
  2. `lineage:memory_search` — records `{"hits": 0, "shortfall": true, "scope": "signals+patterns"}`.
  3. `event:evt_*` — raw event JSON.

## Generated 2-Minute Decision Reports (`scripts/explain_decision.py`)
Reproduce: `PYTHONPATH=src python scripts/explain_decision.py --scenarios S1 S3 S9 --out docs/explanations/`
- [S1 — `dec_C_7_00219`](explanations/s1_dec_C_7_00219.md)
- [S3 — `dec_C_s3_01`](explanations/s3_dec_C_s3_01.md)
- [S9 — `dec_C_s9_7_01`](explanations/s9_dec_C_s9_7_01.md)
