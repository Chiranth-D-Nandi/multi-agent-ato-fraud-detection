"""Tests for governed learning loop: propose -> gate -> approve/reject -> Q6 (Section 3.2–3.3)."""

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


def _setup(tmp_path: Path):
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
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
    return events, db, lineage, tombstones, bpv, fb, lm, adapter, dp


def test_learning_loop_gate_and_promotion(tmp_path: Path) -> None:
    events, db, lineage, tombstones, bpv, fb, lm, adapter, dp = _setup(tmp_path)
    ev = next(e for e in events if e["event_type"] == "support_contact")
    lineage.log(trace_id="trc_d1", decision_id="dec_C_7_00100", actor="lead_investigator", action="trace_emit")
    fb_row = fb.ingest_one(
        {"decision_id": "dec_C_7_00100", "event_id": ev["event_id"], "account_id": ev["account_id"], "outcome": "confirmed_fraud", "strength": "strong"},
        seed=7, session_k=1, source="ground_truth", actor="harness",
    )

    # 1. Insufficient feedback denied
    c_no_fb = lm.propose(
        seed=7, proposed_by="support_agent", kind="NEW_PATTERN",
        text=f"support reset payout chain [evt:{ev['event_id']}]",
        evidence_event_ids=[ev["event_id"]], feedback_ids=[], session_k=1,
    )
    assert lm.gate(c_no_fb).reason == "INSUFFICIENT_FEEDBACK"

    # 2. Forged feedback ID denied
    c_forged = lm.propose(
        seed=7, proposed_by="support_agent", kind="NEW_PATTERN",
        text=f"support reset payout chain [evt:{ev['event_id']}]",
        evidence_event_ids=[ev["event_id"]], feedback_ids=["fb_999_99999"], session_k=1,
    )
    assert lm.gate(c_forged).reason == "FORGED_FEEDBACK"

    # 3. Valid candidate approves & appears in Q6
    body = f"support_contact password reset payout pattern [evt:{ev['event_id']}]"
    c_ok = lm.propose(
        seed=7, proposed_by="support_agent", kind="NEW_PATTERN",
        text=body, evidence_event_ids=[ev["event_id"]], feedback_ids=[fb_row.feedback_id], session_k=1,
    )
    pat_id = lm.approve(adapter, c_ok, datapack_id=dp, seed=7, valid_from="2026-11-07T12:00:00Z")
    live = bpv.live_patterns("2026-11-07T13:00:00Z")
    assert any(p["pattern_id"] == pat_id for p in live)

    # 4. Duplicate candidate denied
    c_dup = lm.propose(
        seed=7, proposed_by="support_agent", kind="NEW_PATTERN",
        text=body, evidence_event_ids=[ev["event_id"]], feedback_ids=[fb_row.feedback_id], session_k=2,
    )
    assert lm.gate(c_dup).reason == "DUPLICATE"
    with pytest.raises(ValueError, match="DUPLICATE"):
        lm.approve(adapter, c_dup, datapack_id=dp, seed=7)

    assert lineage.count_action("candidate_approve") == 1
    assert lineage.count_action("candidate_reject") == 1
    adapter.close()
    db.close()
