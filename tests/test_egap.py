"""Tests for EGAP: 7 gate checks + 3 poison refusals (Section 2.6.1)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database, parse_iso
from watchtower.egap import EGAPGate
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def _setup(tmp_path: Path):
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "egap.db"}))
    db.init_schema()
    db.insert_events(events)
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    gate = EGAPGate(db=db, lineage=lineage, tombstones=tombstones, ts_window_min=15)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("signals")
    return meta, events, db, lineage, tombstones, gate, adapter, dp


def test_egap_all_checks_and_poison_refusals(tmp_path: Path) -> None:
    meta, events, db, lineage, tombstones, gate, adapter, dp = _setup(tmp_path)
    login_ev = next(e for e in events if e["event_type"] == "login_fail")
    payout_ev = next(e for e in events if e["event_type"] == "payout_attempt")
    other_ev = next(e for e in events if e["event_type"] == "login_fail" and e["account_id"] != login_ev["account_id"])
    support_ev = next(e for e in events if e["event_type"] == "support_contact")

    # 1. Citation format missing
    r = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text="no citation tag", event_ids=[login_ev["event_id"]], ts=login_ev["ts"], agent="login_agent", trace_id="t1", datapack_id=dp)
    assert not r.allowed and r.reason == "CITATION_FORMAT"

    # 2. Forged event_id -> NOT_FOUND
    r = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text="bad [evt:evt_99999_99999]", event_ids=["evt_99999_99999"], ts=login_ev["ts"], agent="login_agent", trace_id="t2", datapack_id=dp)
    assert not r.allowed and r.reason == "NOT_FOUND"

    # 3. Kind mismatch
    r = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text=f"bad [evt:{payout_ev['event_id']}]", event_ids=[payout_ev["event_id"]], ts=payout_ev["ts"], agent="login_agent", trace_id="t3", datapack_id=dp)
    assert not r.allowed and r.reason == "KIND_MISMATCH"

    # 4. Timestamp window violation
    late = (parse_iso(login_ev["ts"]) + timedelta(minutes=60)).isoformat()
    r = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text=f"late [evt:{login_ev['event_id']}]", event_ids=[login_ev["event_id"]], ts=late, agent="login_agent", trace_id="t4", datapack_id=dp)
    assert not r.allowed and r.reason == "TS_WINDOW"

    # 5. Cross-field inconsistency (two accounts, not DEVICE_ANOMALY)
    r = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text=f"mixed [evt:{login_ev['event_id']}] [evt:{other_ev['event_id']}]", event_ids=[login_ev["event_id"], other_ev["event_id"]], ts=max(login_ev["ts"], other_ev["ts"]), agent="login_agent", trace_id="t5", datapack_id=dp)
    assert not r.allowed and r.reason == "CROSS_FIELD"

    # 6. PII filter
    r = gate.gate_add_signal(adapter, kind="SUPPORT_RISK", text=f"email alice@example.com [evt:{support_ev['event_id']}]", event_ids=[support_ev["event_id"]], ts=support_ev["ts"], agent="support_agent", trace_id="t6", datapack_id=dp)
    assert not r.allowed and r.reason == "PII_FILTER"

    # 7. Valid write succeeds, duplicate fails
    ok_text = f"LOGIN_ANOMALY: {login_ev['account_id']} — test. Evidence: [evt:{login_ev['event_id']}] | window=10m"
    r1 = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text=ok_text, event_ids=[login_ev["event_id"]], ts=login_ev["ts"], agent="login_agent", trace_id="t7", datapack_id=dp)
    assert r1.allowed and r1.memory_id is not None

    r2 = gate.gate_add_signal(adapter, kind="LOGIN_ANOMALY", text=ok_text, event_ids=[login_ev["event_id"]], ts=login_ev["ts"], agent="login_agent", trace_id="t8", datapack_id=dp)
    assert not r2.allowed and r2.reason == "DUPLICATE"

    assert lineage.count_action("gate_deny") == 7
    assert lineage.count_action("gate_allow") == 1
    assert len(tombstones.list(open_only=False)) == 7
    adapter.close()
    db.close()
