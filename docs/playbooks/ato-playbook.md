# Account Takeover (ATO) Detection Playbook

## Overview
ATO attacks rarely succeed in a single step. Attackers probe across channels before initiating a payout attempt:
1. **Login bursts** — ≥5 `login_fail` events on one account inside 10 minutes (Q1).
2. **Device fan-out** — a single `device_id` shared by ≥3 accounts inside 7 days (Q2).
3. **Geo-jump with reset** — country change followed by login and password reset activity (Q5).
4. **Support-assisted takeover** — password/lockout keywords in support contact followed by reset confirmation (Q3).
5. **Micro-transaction probing** — ≥3 small test transactions within 30 minutes before a payout attempt (Q4).

## Escalation Policy
- **2+ distinct channels** emitting correlated EGAP-verified signals → `STEP_UP` (or `BLOCK` on `payout_attempt`).
- **3+ distinct channels**, OR a **live pattern match** (Q6) with keyword overlap ≥ 0.4 → `BLOCK`.
- Every decision emits a trace card with clickable evidence (`event:`, `sql:`, `memory:`, `artifact:`).
