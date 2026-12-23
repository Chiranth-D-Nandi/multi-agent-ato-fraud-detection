# Video Recording Preflight

Use this checklist right before hitting Record (target length: `4:15`, hard cap `4:30`).

## Environment Setup
1. Open `https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/` in a clean 1280x720 browser window (100% zoom, bookmarks bar hidden).
2. Keep a second tab ready on `docs/TEMPORAL_EVALUATION.md` and a third tab on `docs/EXTERNAL-VALIDATION.md`.
3. Confirm `captions.srt` (full cut) or `captions-60s.srt` (People's Choice cut) is open on a secondary monitor or teleprompter.

## Exact Click-Path Per Beat
| Time | Beat | Exact Clicks | What to Say (Summary) |
|---|---|---|---|
| `0:00-0:15` | Act 1: Hook | Click **Traces** (`#traces`), highlight `dec_C_7_00220` (`BLOCK`) | Three agents saw trouble, one sentence explains why, evidence is one click away. |
| `0:15-0:55` | Act 2: Attack + Ring | Click **Replay** (`#replay`), select **S1**, step through events, click `ring:dev_0042` chip | Attack unfolds across channels. Plain SQL links 5 accounts sharing one device in 7 days. |
| `0:55-1:45` | Act 3: Learning | Click **Learning** (`#learning`), show `feedback_ingest` to `candidate_approve` (`pat_7_001`) | Confirmed attack becomes a gated pattern. Stops 3/3 sub-threshold V2 attacks, 2,200 reuses. |
| `1:45-2:30` | Act 4: Ablations | Switch to `TEMPORAL_EVALUATION.md` R3/R4 table | Revoke learned pattern or disable memory: interception drops from 3/3 straight to 0/3. |
| `2:30-3:05` | Act 5: Honesty | Click **Replay** -> **S3**, show refusal + neutral `NO MEMORY HIT` badge | Forged writes are refused. Routine events with no match say so honestly. |
| `3:05-3:45` | Act 6: External + Stats | Show `EXTERNAL-VALIDATION.md`, then **Benchmark** (`#benchmark`) | CC2026 + PaySim (balance leakage excluded). 50 seeds: 12/12 stopped, 0 false blocks, \$143,096.18. |
| `3:45-4:15` | Act 7: Close | Show live Control Room URL and GitHub repo | Zero backend needed, Apache-2.0, every number pinned by tests. |

## Three Things NOT to Claim
1. Do **not** call synthetic streams, CC2026, or PaySim "real user data" or "production traffic."
2. Do **not** claim cloud Meko datapack creation succeeded or claim live `#548` cloud recall numbers (both remained blocked server-side and `TBD-MEASURED`).
3. Do **not** claim an LLM makes blocking decisions (`LLM_MODE=off` by default).
