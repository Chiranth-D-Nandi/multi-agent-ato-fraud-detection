"""Tests for Tombstone discard audit and re-gated restore (Section 2.6.3)."""

from __future__ import annotations

from pathlib import Path

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.egap import EGAPGate
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def test_tombstone_restore_reruns_egap(tmp_path: Path) -> None:
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    support_ev = next(e for e in events if e["event_type"] == "support_contact")
    login_ev = next(e for e in events if e["event_type"] == "login_fail")

    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "tmb.db"}))
    db.init_schema()
    db.insert_events(events)
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    gate = EGAPGate(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("signals")

    # PII_FILTER denial -> restoring raw content MUST re-deny
    bad = gate.gate_add_signal(
        adapter,
        kind="SUPPORT_RISK",
        text=f"contact user@example.com [evt:{support_ev['event_id']}]",
        event_ids=[support_ev["event_id"]],
        ts=support_ev["ts"],
        agent="support_agent",
        trace_id="trc_pii",
        datapack_id=dp,
    )
    assert not bad.allowed and bad.tombstone_id is not None
    tmb = tombstones.get(bad.tombstone_id)
    retry = gate.gate_add_signal(
        adapter,
        kind=tmb["content"]["kind"],
        text=tmb["content"]["text"],
        event_ids=tmb["content"]["event_ids"],
        ts=tmb["content"]["ts"],
        agent=tmb["content"]["agent"],
        trace_id="trc_restore_pii",
        datapack_id=dp,
    )
    assert not retry.allowed and retry.reason == "PII_FILTER"

    # Fixed citation restore succeeds and marks restored
    fixed_text = f"LOGIN_ANOMALY: {login_ev['account_id']} — recovered. Evidence: [evt:{login_ev['event_id']}]"
    tmb_fix = tombstones.create(
        layer="l1",
        ref_type="signal",
        ref_id="ref_fix",
        reason_code="GATE_DENY",
        content={
            "kind": "LOGIN_ANOMALY",
            "text": fixed_text,
            "event_ids": [login_ev["event_id"]],
            "ts": login_ev["ts"],
            "agent": "login_agent",
        },
    )
    c = tombstones.get(tmb_fix)["content"]
    ok = gate.gate_add_signal(
        adapter,
        kind=c["kind"],
        text=c["text"],
        event_ids=c["event_ids"],
        ts=c["ts"],
        agent=c["agent"],
        trace_id="trc_restore_ok",
        datapack_id=dp,
    )
    assert ok.allowed and ok.memory_id is not None
    tombstones.mark_restored(tmb_fix, ok.memory_id, trace_id="trc_restore_ok")
    assert tombstones.get(tmb_fix)["restored_ref_id"] == ok.memory_id
    adapter.close()
    db.close()
