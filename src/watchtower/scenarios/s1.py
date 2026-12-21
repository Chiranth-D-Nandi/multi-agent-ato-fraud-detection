"""Scenario S1: Fast-burn ATO caught before payout with LOGIN_ANOMALY and trace card."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.pipeline import run


def run_s1(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    events = load_jsonl(meta.events_path)
    sdir = work_dir / "scenarios" / "s1"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "s1.db"}))
    db.init_schema()
    db.reset_tables()
    res = run("C", seed, meta.events_path, db=db, work_dir=sdir, emit_artifacts=True)

    grp_evs = sorted([e for e in events if e["planted_group"] == "ato_fast_01"], key=lambda x: x["seq"])
    grp_eids = {e["event_id"] for e in grp_evs}
    payout_ev = next(e for e in reversed(grp_evs) if e["event_type"] == "payout_attempt")
    confirm_ev = next(e for e in grp_evs if e["event_type"] == "password_reset_confirm")
    dec_by_eid = {d["event_id"]: d for d in res.decisions}
    sigs = db.list_signals(limit=500)
    login_sigs_before_confirm = [
        s for s in sigs
        if s["kind"] == "LOGIN_ANOMALY"
        and any(eid in grp_eids for eid in s["event_ids"])
        and s["ts"] <= confirm_ev["ts"]
    ]
    payout_action = dec_by_eid.get(payout_ev["event_id"], {}).get("action", "allow")
    first_alert = next(
        (e for e in grp_evs if dec_by_eid.get(e["event_id"], {}).get("action") in ("step_up", "block")),
        payout_ev,
    )
    lead_steps = int(first_alert["seq"]) - int(grp_evs[0]["seq"])
    payout_card = next((c for c in res.trace_cards if c["event_id"] == payout_ev["event_id"]), None)
    db.close()

    assertions = {
        "login_anomaly_before_confirm": len(login_sigs_before_confirm) >= 1,
        "payout_blocked": payout_action == "block",
        "lead_steps_ge_3": lead_steps >= 3,
        "trace_card_exists": payout_card is not None,
    }
    return {
        "id": "S1",
        "name": "Fast-burn ATO",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"lead_steps": lead_steps, "payout_action": payout_action, "login_sigs_before_confirm": len(login_sigs_before_confirm)},
        "events": grp_evs,
        "cards": [c for c in res.trace_cards if c.get("planted_group") == "ato_fast_01"],
    }
