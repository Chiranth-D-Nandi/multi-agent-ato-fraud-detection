"""Test S6 crash+resume deep equality."""

from __future__ import annotations

from pathlib import Path

from watchtower.scenarios.s6 import run_s6


def test_crash_and_resume_deep_equal(tmp_path: Path) -> None:
    res = run_s6(seed=7, work_dir=tmp_path, crash_at=813)
    assert res["passed"], f"S6 failed: {res['assertions']}"
