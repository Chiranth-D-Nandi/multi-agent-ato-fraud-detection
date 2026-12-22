"""Tests for Feature C: Honest NO MEMORY HIT shortfall cards & lineage."""

from __future__ import annotations

from pathlib import Path

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter
from watchtower.pipeline import run


def test_shortfall_on_fresh_account_and_false_on_s1_block(tmp_path: Path) -> None:
    meta = generate(7, tmp_path / "gen")
    events = load_jsonl(meta.events_path)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    res = run("C", 7, meta.events_path, db=db, work_dir=tmp_path / "w", emit_artifacts=False)

    # Early allow decisions with no shared signals must carry memory_shortfall=True
    shortfall_cards = [c for c in res.trace_cards if c.get("memory_shortfall") is True]
    assert len(shortfall_cards) >= 1
    assert shortfall_cards[0]["summary"].startswith("NO MEMORY HIT —")
    assert any("Memory shortfall:" in cl for cl in shortfall_cards[0]["claims"])

    # Lineage records shortfall memory_search rows
    lineage = LineageWriter(db)
    ms_rows = lineage.get_by_action("memory_search")
    assert any(r["detail"].get("shortfall") is True for r in ms_rows)

    # S1 payout block decision MUST NOT be a memory shortfall (signals exist)
    s1_payout = next(e for e in reversed(events) if e["planted_group"] == "ato_fast_01" and e["event_type"] == "payout_attempt")
    s1_card = next(c for c in res.trace_cards if c["event_id"] == s1_payout["event_id"])
    assert s1_card["action"] == "BLOCK"
    assert s1_card["memory_shortfall"] is False
    db.close()
