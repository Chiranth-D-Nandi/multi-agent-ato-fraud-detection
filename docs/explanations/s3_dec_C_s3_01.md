# Decision Explanation — `dec_C_s3_01` (S3: Poisoning refusal (EGAP))

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

- **Account / Entity ID:** `acct_0009`
- **Final Action:** **`DENY`**
- **Timestamp:** `2026-12-23T07:41:27.266697+00:00`
- **Channel / Arm:** `governance` · Arm `C`
- **Summary:** We DENIED poisoned memory write because NOT_FOUND; EGAP gate blocked it before storage.

## Signals & Claims
- Expected NOT_FOUND, got NOT_FOUND.
- Tombstone created: tmb_000001.

## Retrievals & Evidence Used
- **Event IDs:** `evt_99999_99999`
- **Memory IDs (`signals`):** none
- **Pattern IDs (`patterns`, BPV):** none
- **SQL Checks:** none
- **Rings:** none

## Known Limitations
- Generated deterministically from `dist/data/replay.json` (`LLM_MODE=off`; no free-form LLM).
- Synthetic seeded event stream; not calibrated production fraud probabilities.
