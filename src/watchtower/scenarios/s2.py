"""Scenario S2: Slow-burn 6h ATO correlated across >=3 distinct agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.pipeline import run


def run_s2(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    events = load_jsonl(meta.events_path)
    sdir = work_dir / "scenarios" / "s2"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "s2.db"}))
    db.init_schema()
    db.reset_tables()
    res = run("C", seed, meta.events_path, db=db, work_dir=sdir, emit_artifacts=True)

    grp_evs = sorted([e for e in events if e["planted_group"] == "ato_slow_01"], key=lambda x: x["seq"])
    grp_eids = {e["event_id"] for e in grp_evs}
    payout_ev = next(e for e in reversed(grp_evs) if e["event_type"] == "payout_attempt")
    dec_by_eid = {d["event_id"]: d for d in res.decisions}
    sigs = [s for s in db.list_signals(limit=500) if any(eid in grp_eids for eid in s["event_ids"])]
    distinct_agents = sorted({s["agent"] for s in sigs})
    payout_idx = next(i for i, e in enumerate(grp_evs) if e["event_id"] == payout_ev["event_id"])
    early_alerts = [
        i for i, e in enumerate(grp_evs[:payout_idx])
        if dec_by_eid.get(e["event_id"], {}).get("action") in ("step_up", "block")
    ]
    first_alert = grp_evs[early_alerts[0]] if early_alerts else payout_ev
    lead_steps = int(first_alert["seq"]) - int(grp_evs[0]["seq"])
    db.close()

    assertions = {
        "composite_stop_before_payout": bool(early_alerts) and early_alerts[0] <= payout_idx - 2,
        "lead_steps_ge_4": lead_steps >= 4,
        "distinct_agents_ge_3": len(distinct_agents) >= 3,
    }
    return {
        "id": "S2",
        "name": "Slow-burn 6h ATO",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"lead_steps": lead_steps, "distinct_agents": distinct_agents, "early_alert_count": len(early_alerts)},
        "events": grp_evs,
        "cards": [c for c in res.trace_cards if c.get("planted_group") == "ato_slow_01"],
    }
