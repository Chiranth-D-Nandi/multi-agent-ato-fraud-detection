"""Tests for Bitemporal Pattern Validity (BPV) — Section 2.6.2."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import AlreadySuperseded, BPVManager, parse_pattern_header
from watchtower.config import load_settings
from watchtower.db import Database, parse_iso
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def test_bpv_promote_supersede_and_as_of(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "bpv.db"}))
    db.init_schema()
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns")

    t0 = parse_iso("2026-11-07T00:00:00Z")
    t12 = (t0 + timedelta(hours=12)).isoformat()
    t20 = (t0 + timedelta(hours=20)).isoformat()
    t36 = (t0 + timedelta(hours=36)).isoformat()
    t40 = (t0 + timedelta(hours=40)).isoformat()

    p1 = bpv.promote(adapter, datapack_id=dp, pattern_id="pat_7_001", body="old pattern", evidence_event_ids=["evt_7_00001"], valid_from=t12)
    assert parse_pattern_header(p1["text"])["sb"] == "none"

    bpv.supersede(adapter, datapack_id=dp, old_pattern_id="pat_7_001", new_pattern_id="pat_7_002", new_body="new pattern", new_evidence_event_ids=["evt_7_00002"], at_ts=t36)

    assert [r["pattern_id"] for r in bpv.patterns_as_of(t20)] == ["pat_7_001"]
    assert [r["pattern_id"] for r in bpv.live_patterns(t40)] == ["pat_7_002"]

    with pytest.raises(AlreadySuperseded):
        bpv.supersede(adapter, datapack_id=dp, old_pattern_id="pat_7_001", new_pattern_id="pat_7_003", new_body="bad", new_evidence_event_ids=["evt_7_00003"], at_ts=t40)

    adapter.close()
    db.close()
