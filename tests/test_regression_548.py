"""Regression test for Meko Cloud issue #548 (promoted memory recall + stale index guard)."""

from __future__ import annotations

from pathlib import Path

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import BPVManager
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def test_regression_548_promote_and_supersede_filter(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "r548.db"}))
    db.init_schema()
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns")

    bpv.promote(
        adapter,
        datapack_id=dp,
        pattern_id="pat_7_548a",
        body="xyzzymarker device fanout pattern alpha",
        evidence_event_ids=["evt_7_00001"],
        valid_from="2026-11-07T01:00:00Z",
    )
    raw_hits = adapter.memory_search(dp, "xyzzymarker", top_k=5)
    assert len(raw_hits) == 1
    assert [r["pattern_id"] for r in bpv.live_patterns("2026-11-07T02:00:00Z")] == ["pat_7_548a"]

    bpv.supersede(
        adapter,
        datapack_id=dp,
        old_pattern_id="pat_7_548a",
        new_pattern_id="pat_7_548b",
        new_body="updated device fanout pattern beta",
        new_evidence_event_ids=["evt_7_00002"],
        at_ts="2026-11-07T03:00:00Z",
    )
    # Even if stale search index still returns pat_7_548a, defense-in-depth filter drops it!
    stale_hits = adapter.memory_search(dp, "xyzzymarker", top_k=5)
    filtered = bpv.filter_search_hits(stale_hits, "2026-11-07T04:00:00Z")
    assert filtered == []
    assert [r["pattern_id"] for r in bpv.live_patterns("2026-11-07T04:00:00Z")] == ["pat_7_548b"]
    adapter.close()
    db.close()
