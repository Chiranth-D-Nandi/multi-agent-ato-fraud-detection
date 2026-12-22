"""Adversarial red-team tests (P2-3): approval race & revoked-pattern serve-time drop."""

from __future__ import annotations

from pathlib import Path

import pytest

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import BPVManager
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.feedback import FeedbackStore
from watchtower.generator.events import generate, load_jsonl
from watchtower.learning import LearningManager
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore


def test_redteam_double_approve_race_rejected(tmp_path: Path) -> None:
    """Two concurrent/sequential approve calls on the same pattern content must reject the second."""
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    ev = next(e for e in events if e["event_type"] == "support_contact")

    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    db.insert_events(events)
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    rev = RevocationManager(db=db, lineage=lineage, tombstones=tombstones)
    fb = FeedbackStore(db, lineage)
    lm = LearningManager(db=db, lineage=lineage, tombstones=tombstones, bpv=bpv, revocation=rev, feedback=fb)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns")

    lineage.log(trace_id="trc_rt1", decision_id="dec_C_7_00050", actor="lead_investigator", action="trace_emit")
    fb_row = fb.ingest_one(
        {"decision_id": "dec_C_7_00050", "event_id": ev["event_id"], "account_id": ev["account_id"], "outcome": "confirmed_fraud", "strength": "strong"},
        seed=7, session_k=1, source="ground_truth", actor="harness",
    )
    body = f"SUPPORT_RISK password reset takeover chain [evt:{ev['event_id']}]"
    c1 = lm.propose(seed=7, proposed_by="support_agent", kind="NEW_PATTERN", text=body, evidence_event_ids=[ev["event_id"]], feedback_ids=[fb_row.feedback_id], session_k=1)
    c2 = lm.propose(seed=7, proposed_by="support_agent", kind="NEW_PATTERN", text=body, evidence_event_ids=[ev["event_id"]], feedback_ids=[fb_row.feedback_id], session_k=1)

    pat_id = lm.approve(adapter, c1, datapack_id=dp, seed=7, trace_id="trc_race_1")
    assert pat_id.startswith("pat_7_")
    with pytest.raises(ValueError, match="DUPLICATE"):
        lm.approve(adapter, c2, datapack_id=dp, seed=7, trace_id="trc_race_2")

    adapter.close()
    db.close()


def test_redteam_revoked_pattern_dropped_at_serve_time(tmp_path: Path) -> None:
    """Even when a revoked pattern remains inside stale FTS search results, Q6 & filter_search_hits drop it."""
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    rev = RevocationManager(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns")

    bpv.promote(
        adapter,
        datapack_id=dp,
        pattern_id="pat_7_rt_rev",
        body="uniquetokenrevoked password reset block pattern",
        evidence_event_ids=["evt_7_00001"],
        valid_from="2026-11-07T01:00:00Z",
    )
    rev.revoke("pat_7_rt_rev", reason="red-team revocation test", actor="reviewer", at_ts="2026-11-07T02:00:00Z")

    stale_hits = adapter.memory_search(dp, "uniquetokenrevoked", top_k=5)
    assert len(stale_hits) == 1  # Still present in stale index
    assert bpv.filter_search_hits(stale_hits, "2026-11-07T03:00:00Z") == []
    assert bpv.live_patterns("2026-11-07T03:00:00Z") == []

    adapter.close()
    db.close()
