# Memory Poisoning Defense & Governance Playbook

## EGAP — Evidence-Gated Anti-Poisoning
Every memory write to the `signals` datapack must pass 7 sequential checks:
1. Citation format (`[evt:evt_<seed>_<seq>]`, 1 to 5 citations).
2. Event existence in SQL `events` table.
3. Kind-to-event-type consistency (`LOGIN_ANOMALY` cannot cite `payout_attempt`).
4. Timestamp window (≤ 15 minutes from latest cited event).
5. Cross-field consistency (single account, or shared `device_id` for `DEVICE_ANOMALY`).
6. PII regex filter (blocks email, SSN, card, and phone patterns).
7. Duplicate suppression via normalized SHA-256 `text_hash`.

## Refusal & Recovery
- Every refused write produces a `gate_deny` lineage row, a tombstone with the full payload, and a refusal trace card.
- Restoring a tombstone **always re-runs all EGAP checks** — restore never bypasses the gate.
- Human-in-the-loop pattern promotions require an unexpired approval bound to both `trace_id` and `sha256(canonical_json(request))`.
