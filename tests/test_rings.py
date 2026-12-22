"""Tests for Feature B: Explainable SQL fraud-ring linkage (q8_device_ring / q8_ip_ring)."""

from __future__ import annotations

from pathlib import Path

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter
from watchtower.pipeline import run
from watchtower.rings import find_rings


def test_device_ring_detects_dfarm_and_excludes_family_dev(tmp_path: Path) -> None:
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    db.insert_events(events)

    last_ts = events[-1]["ts"]
    rings = find_rings(db, ts=last_ts, min_accounts=3)
    dev_rings = {r.key: r for r in rings if r.kind == "device"}

    assert "dev_0042" in dev_rings
    assert dev_rings["dev_0042"].accounts == 5
    # Benign family device has only 2 accounts -> MUST be excluded at min_accounts=3
    assert "dev_0395" not in dev_rings
    db.close()


def test_ip_ring_fixture_reserved_range_only(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    fixture_events = [
        {
            "event_id": f"evt_99_0000{i}",
            "seed": 99,
            "seq": i,
            "ts": f"2026-11-07T01:0{i}:00Z",
            "account_id": f"acct_090{i}",
            "event_type": "login_success",
            "channel": "login",
            "ip": "198.51.100.77",
            "device_id": f"dev_090{i}",
            "geo": "US-NYC",
            "amount_usd": None,
            "payload_text": "synthetic ip ring fixture",
            "is_planted_ato": False,
            "planted_group": None,
            "benign_group": None,
        }
        for i in range(1, 4)
    ]
    db.insert_events(fixture_events)
    rings = find_rings(db, ip="198.51.100.77", ts="2026-11-07T02:00:00Z", min_accounts=3)
    assert len(rings) == 1
    assert rings[0].kind == "ip"
    assert rings[0].accounts == 3
    assert rings[0].key.startswith("198.51.100.")
    db.close()


def test_arm_c_emits_ring_ids_and_lineage(tmp_path: Path) -> None:
    meta = generate(7, tmp_path / "gen")
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    res = run("C", 7, meta.events_path, db=db, work_dir=tmp_path / "w", emit_artifacts=False)
    lineage = LineageWriter(db)
    q8_rows = [r for r in lineage.get_by_action("sql_query") if r.get("ref_id") == "q8_device_ring"]
    assert len(q8_rows) >= 1
    assert any(c.get("ring_ids") for c in res.trace_cards)
    db.close()
