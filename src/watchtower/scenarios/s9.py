"""Scenario S9: Promo-abuse farm ring (F2 — promo_redeem, coupon_stack, referral_bonus)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.rings import find_promo_rings, render_ring_svg


def run_s9(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    """Self-contained promo farm ring scenario with >=5 coordinated accounts + 1 legit user."""
    events: list[dict[str, Any]] = []
    promo_code = "WELCOME50"
    referrer = "acct_9001"
    farm_accounts = [f"acct_900{i}" for i in range(1, 6)]  # 5 fresh accounts

    for idx, acct in enumerate(farm_accounts, start=1):
        events.append({
            "event_id": f"evt_{seed}_90{idx:02d}",
            "seq": 900 + idx * 3 - 2,
            "ts": f"2026-11-09T01:0{idx}:00Z",
            "account_id": acct,
            "channel": "transaction",
            "event_type": "promo_redeem",
            "payload": {"promo_code": promo_code, "channel": "web", "referrer": referrer},
            "payload_text": f"promo_redeem code={promo_code} referrer={referrer} channel=web",
        })
        events.append({
            "event_id": f"evt_{seed}_90{idx:02d}b",
            "seq": 900 + idx * 3 - 1,
            "ts": f"2026-11-09T01:0{idx}:20Z",
            "account_id": acct,
            "channel": "transaction",
            "event_type": "coupon_stack",
            "payload": {"promo_code": promo_code, "channel": "web", "referrer": referrer},
            "payload_text": f"coupon_stack code={promo_code} stacked=true",
        })
        if idx > 1:
            events.append({
                "event_id": f"evt_{seed}_90{idx:02d}c",
                "seq": 900 + idx * 3,
                "ts": f"2026-11-09T01:0{idx}:40Z",
                "account_id": acct,
                "channel": "transaction",
                "event_type": "referral_bonus",
                "payload": {"promo_code": promo_code, "channel": "web", "referrer": referrer},
                "payload_text": f"referral_bonus code={promo_code} referrer={referrer}",
            })

    # Legitimate solo promo user (precision check: must NOT be grouped into WELCOME50 ring)
    events.append({
        "event_id": f"evt_{seed}_9099",
        "seq": 950,
        "ts": "2026-11-09T01:10:00Z",
        "account_id": "acct_legit_promo",
        "channel": "transaction",
        "event_type": "promo_redeem",
        "payload": {"promo_code": "SPRING10", "channel": "mobile", "referrer": ""},
        "payload_text": "promo_redeem code=SPRING10 channel=mobile (legit user)",
    })

    rings = find_promo_rings(events, min_accounts=3)
    farm_ring = next((r for r in rings if r.key == promo_code), None)
    legit_flagged = any("acct_legit_promo" in r.members for r in rings)
    svg = render_ring_svg(farm_ring) if farm_ring else ""

    assertions = {
        "promo_ring_detected": farm_ring is not None,
        "at_least_5_accounts": farm_ring is not None and farm_ring.accounts >= 5,
        "legit_user_not_flagged": not legit_flagged,
        "inline_svg_generated": "<svg" in svg and "WELCOME50" in svg,
    }
    sql_path = Path(__file__).resolve().parents[3] / "sql" / "queries" / "q9_promo_ring.sql"
    sql_text = sql_path.read_text(encoding="utf-8") if sql_path.exists() else "q9_promo_ring.sql"

    cards: list[dict[str, Any]] = []
    if farm_ring:
        cards.append({
            "decision_id": f"dec_C_s9_{seed}_01",
            "trace_id": f"trc_s9_{seed}_promo",
            "artifact_id": f"card_s9_{seed}",
            "event_id": events[0]["event_id"],
            "seq": 951,
            "ts": "2026-11-09T01:11:00Z",
            "account_id": farm_ring.members[0],
            "event_type": "promo_redeem",
            "channel": "transaction",
            "arm": "C",
            "action": "STEP_UP",
            "primary_reason": f"Promo farm ring detected: {farm_ring.key} shared by {farm_ring.accounts} fresh accounts",
            "summary": f"We flagged promo code {farm_ring.key} redeemed across {farm_ring.accounts} linked accounts via q9_promo_ring (legit user acct_legit_promo untouched).",
            "claims": [
                f"ring:{farm_ring.key} ({farm_ring.accounts} accounts) via q9_promo_ring.",
                "Legitimate promo user on SPRING10 was not flagged.",
            ],
            "evidence_event_ids": [e["event_id"] for e in events[:5]],
            "memory_ids": [],
            "sql_checks": [{"query": "q9_promo_ring", "rows": farm_ring.accounts, "sql": sql_text}],
            "ring_ids": [farm_ring.ring_id],
            "rings": [
                {
                    "ring_id": farm_ring.ring_id,
                    "kind": farm_ring.kind,
                    "key": farm_ring.key,
                    "accounts": farm_ring.accounts,
                    "members": farm_ring.members,
                    "first_seen": farm_ring.first_seen,
                    "last_seen": farm_ring.last_seen,
                    "sql_query": "q9_promo_ring",
                    "sql_text": sql_text,
                    "svg": svg,
                }
            ],
            "matched_pattern_ids": [],
        })

    return {
        "id": "S9",
        "name": "Promo-abuse farm ring (q9_promo_ring)",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {
            "rings_found": len(rings),
            "farm_accounts": farm_ring.accounts if farm_ring else 0,
            "legit_flagged": legit_flagged,
        },
        "events": events,
        "cards": cards,
    }
