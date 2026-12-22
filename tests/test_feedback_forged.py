"""Tests for feedback anti-forgery checks (Section 3.1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.feedback import FeedbackError, FeedbackStore
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter


def test_feedback_forged_and_self_confirm_denied(tmp_path: Path) -> None:
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    ev = events[0]

    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    db.insert_events(events)
    lineage = LineageWriter(db)
    fb = FeedbackStore(db, lineage)

    # Seed one real decision in lineage
    lineage.log(
        trace_id="trc_real_1",
        decision_id="dec_C_7_00001",
        actor="lead_investigator",
        action="trace_emit",
    )

    # 1. Forged decision_id rejected
    with pytest.raises(FeedbackError, match="decision_id not found"):
        fb.ingest_one(
            {"decision_id": "dec_FAKE_99999", "event_id": ev["event_id"], "outcome": "confirmed_fraud", "strength": "strong"},
            seed=7, session_k=1, source="analyst", actor="analyst_1",
        )

    # 2. Nonexistent event_id rejected
    with pytest.raises(FeedbackError, match="event_id not found"):
        fb.ingest_one(
            {"decision_id": "dec_C_7_00001", "event_id": "evt_99999_99999", "outcome": "confirmed_fraud", "strength": "strong"},
            seed=7, session_k=1, source="analyst", actor="analyst_1",
        )

    # 3. Model self-confirmation rejected (agent actor with source=ground_truth)
    with pytest.raises(FeedbackError, match="cannot self-confirm"):
        fb.ingest_one(
            {"decision_id": "dec_C_7_00001", "event_id": ev["event_id"], "outcome": "confirmed_fraud", "strength": "strong"},
            seed=7, session_k=1, source="ground_truth", actor="lead_investigator",
        )

    # 4. Strength mismatch rejected
    with pytest.raises(FeedbackError, match="requires strength"):
        fb.ingest_one(
            {"decision_id": "dec_C_7_00001", "event_id": ev["event_id"], "outcome": "confirmed_fraud", "strength": "weak"},
            seed=7, session_k=1, source="ground_truth", actor="harness",
        )

    # 5. Valid feedback succeeds; duplicate rejected
    row = fb.ingest_one(
        {"decision_id": "dec_C_7_00001", "event_id": ev["event_id"], "account_id": ev["account_id"], "outcome": "confirmed_fraud", "strength": "strong"},
        seed=7, session_k=1, source="ground_truth", actor="harness",
    )
    assert row.feedback_id.startswith("fb_7_")
    with pytest.raises(FeedbackError, match="Duplicate"):
        fb.ingest_one(
            {"decision_id": "dec_C_7_00001", "event_id": ev["event_id"], "outcome": "confirmed_fraud", "strength": "strong"},
            seed=7, session_k=1, source="ground_truth", actor="harness",
        )

    assert lineage.count_action("feedback_ingest", outcome="deny") == 5
    assert lineage.count_action("feedback_ingest", outcome="ok") == 1
    db.close()
