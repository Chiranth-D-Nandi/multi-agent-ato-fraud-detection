"""Tests for sessionized generator & R1 (V2 base-undetectable) (Section 4.1 & 4.3)."""

from __future__ import annotations

from pathlib import Path

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.generator.sessions import generate_sessions
from watchtower.pipeline import run


def test_base_events_byte_identical_with_sessions(tmp_path: Path) -> None:
    m1 = generate(7, tmp_path / "base1")
    generate_sessions(7, tmp_path / "sessions")
    m2 = generate(7, tmp_path / "base2")
    assert m1.sha256 == m2.sha256
    assert Path(m1.events_path).read_bytes() == Path(m2.events_path).read_bytes()


def test_sessions_determinism_and_schedule(tmp_path: Path) -> None:
    s1 = generate_sessions(7, tmp_path / "a")
    s2 = generate_sessions(7, tmp_path / "b")
    assert s1.total_events == s2.total_events
    assert 1800 <= s1.total_events <= 2200
    for k in ("1", "2", "3", "4", "5", "6"):
        assert s1.sessions[k]["sha256"] == s2.sessions[k]["sha256"]
    assert s1.sessions["1"]["variant"] == "V1"
    assert s1.sessions["3"]["variant"] == "V2"
    assert s1.sessions["5"]["variant"] == "V1_PRIME"
    assert s1.sessions["6"]["variant"] == "V3"
    assert Path(s1.feedback_poison_path).exists()


def test_v2_base_undetectable(tmp_path: Path) -> None:
    """R1: Un-adapted Arm C must NOT emit block/step_up at or before password_reset_confirm on V2 groups."""
    smeta = generate_sessions(7, tmp_path / "sessions")
    for sk in ("3", "4"):
        sp = smeta.sessions[sk]["path"]
        events = load_jsonl(sp)
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
        db.init_schema()
        res = run("C", 7, sp, db=db, work_dir=tmp_path / f"w_{sk}", emit_artifacts=False)
        dec_by_eid = {d["event_id"]: d for d in res.decisions}
        for grp, eids in smeta.sessions[sk]["planted_groups"].items():
            grp_evs = sorted([e for e in events if e["event_id"] in eids], key=lambda x: x["seq"])
            confirm_ev = next(e for e in grp_evs if e["event_type"] == "password_reset_confirm")
            for e in grp_evs:
                if int(e["seq"]) <= int(confirm_ev["seq"]):
                    action = dec_by_eid[e["event_id"]]["action"]
                    assert action == "allow", (
                        f"R1 failed: un-adapted Arm C fired {action} on V2 group {grp} event {e['event_type']}"
                    )
        db.close()
