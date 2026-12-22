"""Tests for dynamic case DB resolution in POST /api/feedback (M1)."""

from __future__ import annotations

from pathlib import Path

from watchtower.web import main as web_main


def test_resolve_case_db_picks_newest(tmp_path: Path, monkeypatch) -> None:
    s1_dir = tmp_path / "data" / "scenarios" / "s1"
    s2_dir = tmp_path / "data" / "scenarios" / "s2"
    s1_dir.mkdir(parents=True)
    s2_dir.mkdir(parents=True)
    db1 = s1_dir / "s1.db"
    db2 = s2_dir / "s2.db"
    db1.write_text("", encoding="utf-8")
    db2.write_text("", encoding="utf-8")
    # Make db2 strictly newer than db1
    import os

    os.utime(db1, (1000, 1000))
    os.utime(db2, (2000, 2000))

    monkeypatch.setattr(web_main, "REPO_ROOT", tmp_path)
    resolved = web_main._resolve_case_db()
    assert resolved == db2
