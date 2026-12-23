# Decision Explanation — `dec_C_s9_7_01` (S9: Promo-abuse farm ring (q9_promo_ring))

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Account / Entity ID:** `acct_9001`
- **Final Action:** **`STEP_UP`**
- **Timestamp:** `2026-11-09T01:11:00Z`
- **Channel / Arm:** `transaction` · Arm `C`
- **Summary:** We flagged promo code WELCOME50 redeemed across 5 linked accounts via q9_promo_ring (legit user acct_legit_promo untouched).

## Signals & Claims
- ring:WELCOME50 (5 accounts) via q9_promo_ring.
- Legitimate promo user on SPRING10 was not flagged.

## Retrievals & Evidence Used
- **Event IDs:** `evt_7_9001`, `evt_7_9001b`, `evt_7_9002`, `evt_7_9002b`, `evt_7_9002c`
- **Memory IDs (`signals`):** none
- **Pattern IDs (`patterns`, BPV):** none
- **SQL Checks:** `q9_promo_ring` (5 rows)
- **Rings:** `ring:promo:WELCOME50:5accts` (5 accounts)

## Known Limitations
- Generated deterministically from `dist/data/replay.json` (`LLM_MODE=off`; no free-form LLM).
- Synthetic seeded event stream; not calibrated production fraud probabilities.
