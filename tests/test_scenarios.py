"""Test all 6 judge scenarios S1..S6 (Section 4.3)."""

from __future__ import annotations

from pathlib import Path

from watchtower.scenarios import run_all_scenarios


def test_all_six_scenarios_pass(tmp_path: Path) -> None:
    results = run_all_scenarios(seed=7, work_dir=tmp_path / "data", out_path=tmp_path / "scenarios.json")
    assert len(results) == 9
    for r in results:
        assert r["passed"], f"Scenario {r['id']} failed: {r['assertions']}"
