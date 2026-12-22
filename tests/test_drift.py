"""Tests for drift monitoring: PSI, KS, staleness, and determinism (Section 5)."""

from __future__ import annotations

from pathlib import Path

from watchtower.drift import DriftMonitor
from watchtower.generator.events import load_jsonl
from watchtower.generator.sessions import generate_sessions


def test_drift_stationary_vs_shift_and_determinism(tmp_path: Path) -> None:
    dm = DriftMonitor(psi_threshold=0.2, ks_threshold=0.25)

    # (b) Boundary 2->3 (V1->V2 shift): >=1 alert on >=2 of 3 seeds
    shifted_seeds = 0
    for seed in (7, 42, 1337):
        smeta = generate_sessions(seed, tmp_path / f"s_{seed}")
        s1 = load_jsonl(smeta.sessions["1"]["path"])
        s2 = load_jsonl(smeta.sessions["2"]["path"])
        s3 = load_jsonl(smeta.sessions["3"]["path"])
        s4 = load_jsonl(smeta.sessions["4"]["path"])

        alerts_1_2 = dm.compare_sessions(prev_session_k=1, prev_events=s1, curr_session_k=2, curr_events=s2)
        assert alerts_1_2 == [], f"Expected 0 drift alerts on stationary S1->S2 (seed={seed}), got {alerts_1_2}"

        alerts_2_3 = dm.compare_sessions(prev_session_k=2, prev_events=s2, curr_session_k=3, curr_events=s3)
        if alerts_2_3:
            shifted_seeds += 1

        # (d) Determinism
        alerts_2_3_again = dm.compare_sessions(prev_session_k=2, prev_events=s2, curr_session_k=3, curr_events=s3)
        assert [(a.feature, a.psi, a.ks_stat) for a in alerts_2_3] == [
            (a.feature, a.psi, a.ks_stat) for a in alerts_2_3_again
        ]

        # (c) Staleness flags old V1 pattern in session 4 after shift
        stale = dm.check_pattern_staleness(
            pattern_id=f"pat_{seed}_001",
            origin_session_k=1,
            origin_events=s1,
            curr_session_k=4,
            curr_events=s4,
            fp_count=0,
        )
        assert stale is not None and stale.kind == "memory_staleness"

    assert shifted_seeds >= 2, f"Expected drift alert on >=2 of 3 seeds, got {shifted_seeds}"
