"""Scenario S4: Bitemporal pattern supersession and point-in-time query."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import BPVManager, parse_pattern_header
from watchtower.config import load_settings
from watchtower.db import Database, parse_iso
from watchtower.generator.events import generate
from watchtower.ids import pattern_id
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def run_s4(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    sdir = work_dir / "scenarios" / "s4"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "s4.db"}))
    db.init_schema()
    db.reset_tables()
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(sdir / "local")
    dp = adapter.datapack_create("patterns")

    t0 = parse_iso("2026-11-07T00:00:00Z")
    t12 = (t0 + timedelta(hours=12)).isoformat()
    t20 = (t0 + timedelta(hours=20)).isoformat()
    t36 = (t0 + timedelta(hours=36)).isoformat()
    t40 = (t0 + timedelta(hours=40)).isoformat()

    p1_id = pattern_id(seed, 1)
    p2_id = pattern_id(seed, 2)
    sample_evs = list(meta.planted.get("ato_dfarm_01", ["evt_7_00001"]))[:2]

    bpv.promote(
        adapter,
        datapack_id=dp,
        pattern_id=p1_id,
        body="device_farm dev_0042 shared across 3+ accounts triggers payout risk",
        evidence_event_ids=sample_evs,
        valid_from=t12,
        trace_id="trc_s4_promote",
    )
    bpv.supersede(
        adapter,
        datapack_id=dp,
        old_pattern_id=p1_id,
        new_pattern_id=p2_id,
        new_body="device_farm dev_0042 shared across 3+ accounts + password_reset_confirm triggers high-confidence block",
        new_evidence_event_ids=sample_evs,
        at_ts=t36,
        trace_id="trc_s4_supersede",
    )

    at_20 = bpv.patterns_as_of(t20)
    live_40 = bpv.live_patterns(t40)
    old_row = bpv._get_pattern(p1_id) or {}
    old_hdr = parse_pattern_header(old_row.get("text", ""))
    tmbs = [t for t in tombstones.list(open_only=False) if t["reason_code"] == "SUPERSEDED"]

    adapter.close()
    db.close()

    assertions = {
        "as_of_20h_returns_p1_only": [r["pattern_id"] for r in at_20] == [p1_id],
        "live_40h_returns_p2_only": [r["pattern_id"] for r in live_40] == [p2_id],
        "p1_header_shows_superseded_by_p2": old_hdr is not None and old_hdr["sb"] == p2_id,
        "superseded_tombstone_exists": len(tmbs) >= 1,
    }
    cards = [
        {
            "decision_id": "dec_C_s4_01",
            "trace_id": "trc_s4_supersede",
            "artifact_id": f"card_s4_{p2_id}",
            "event_id": sample_evs[0],
            "seq": 1,
            "ts": t36,
            "account_id": "system",
            "event_type": "pattern_supersede",
            "channel": "governance",
            "arm": "C",
            "action": "ALLOW",
            "primary_reason": f"{p1_id} superseded by {p2_id} with bitemporal validity headers",
            "summary": f"We SUPERSEDED {p1_id} with {p2_id}; as_of(+20h) returns {p1_id} while live Q6 at +40h returns {p2_id}.",
            "claims": [f"as_of(+20h) -> {[r['pattern_id'] for r in at_20]}", f"live(+40h) -> {[r['pattern_id'] for r in live_40]}"],
            "evidence_event_ids": sample_evs,
            "memory_ids": [],
            "sql_checks": [{"query": "q6_patterns_at", "result": at_20}, {"query": "q6_patterns_current", "result": live_40}],
            "matched_pattern_ids": [p2_id],
        }
    ]
    return {
        "id": "S4",
        "name": "Bitemporal supersession (BPV)",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"as_of_20h": [r["pattern_id"] for r in at_20], "live_40h": [r["pattern_id"] for r in live_40]},
        "events": [],
        "cards": cards,
    }
