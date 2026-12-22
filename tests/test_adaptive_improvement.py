"""R2 (adaptive improvement), R3 (ablation pattern necessity), and S7/S8 tests (Section 4.3 & 4.4)."""

from __future__ import annotations

from pathlib import Path

from watchtower.harness.sessions import run_seed_sessions
from watchtower.scenarios.s7 import run_s7
from watchtower.scenarios.s8 import run_s8


def test_adaptive_improvement_r2(tmp_path: Path) -> None:
    """R2: Over >=3 seeds, Arm C intercepts >=1 V2 group before confirm in >=2/3 seeds while Arm B intercepts 0."""
    c_hits = 0
    b_hits = 0
    total_promoted = 0
    total_reuse = 0
    for seed in (7, 42, 1337):
        rows_b, _ = run_seed_sessions(seed, "B", data_dir=tmp_path / "sess")
        rows_c, _ = run_seed_sessions(seed, "C", data_dir=tmp_path / "sess")
        b_v2 = sum(int(r["intercepted_before_confirm"]) for r in rows_b if int(r["session_k"]) in (3, 4))
        c_v2 = sum(int(r["intercepted_before_confirm"]) for r in rows_c if int(r["session_k"]) in (3, 4))
        b_hits += b_v2
        if c_v2 >= 1:
            c_hits += 1
        total_promoted += max(int(r["patterns_promoted_cumulative"]) for r in rows_c)
        total_reuse += sum(int(r["reuse_citations"]) for r in rows_c)

    assert b_hits == 0, f"Arm B should intercept 0 V2 groups before confirm, got {b_hits}"
    assert c_hits >= 2, f"Expected Arm C to intercept V2 in >=2/3 seeds, got {c_hits}"
    assert total_promoted >= 1
    assert total_reuse >= 1


def test_ablation_pattern_necessity_r3(tmp_path: Path) -> None:
    """R3: Revoking learned patterns after session 2 reverts V2 interception back to 0."""
    rows_full, _ = run_seed_sessions(7, "C", data_dir=tmp_path / "sess")
    rows_revoked, _ = run_seed_sessions(7, "C", data_dir=tmp_path / "sess", revoke_after_session=2)

    v2_full = sum(int(r["intercepted_before_confirm"]) for r in rows_full if int(r["session_k"]) in (3, 4))
    v2_revoked = sum(int(r["intercepted_before_confirm"]) for r in rows_revoked if int(r["session_k"]) in (3, 4))
    assert v2_full >= 1
    assert v2_revoked == 0, f"Revoking learned pattern should revert V2 interception to 0, got {v2_revoked}"


def test_s7_and_s8_scenarios(tmp_path: Path) -> None:
    r7 = run_s7(seed=7, work_dir=tmp_path / "sess")
    assert r7["passed"], f"S7 failed: {r7['assertions']}"
    r8 = run_s8(seed=7, work_dir=tmp_path / "gen")
    assert r8["passed"], f"S8 failed: {r8['assertions']}"
