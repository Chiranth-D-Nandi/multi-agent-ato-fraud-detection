"""Integrity test: docs/TEMPORAL_EVALUATION.md matches out/sessions/summary_sessions.json."""

from __future__ import annotations

import json

from watchtower.config import REPO_ROOT
from watchtower.harness.report import HONESTY_BANNER


def test_temporal_docs_match_summary() -> None:
    sum_path = REPO_ROOT / "out" / "sessions" / "summary_sessions.json"
    doc_path = REPO_ROOT / "docs" / "TEMPORAL_EVALUATION.md"
    assert sum_path.exists(), "out/sessions/summary_sessions.json missing"
    assert doc_path.exists(), "docs/TEMPORAL_EVALUATION.md missing"

    summary = json.loads(sum_path.read_text(encoding="utf-8"))
    md = doc_path.read_text(encoding="utf-8")
    assert HONESTY_BANNER in md

    for arm in summary["arms"]:
        v2_ic = f"{summary['adaptive_gain'][arm]['v2_intercepted_before_confirm_mean']:.2f}"
        assert v2_ic in md, f"Expected Arm {arm} v2_ic={v2_ic} in docs/TEMPORAL_EVALUATION.md"

    tot = summary["totals"]
    assert str(tot["patterns_promoted_arm_c"]) in md
    assert str(tot["reuse_citations_arm_c"]) in md
    assert str(tot["memory_shortfalls_arm_c"]) in md
    assert tot["patterns_promoted_arm_c"] > 0
    assert tot["reuse_citations_arm_c"] >= 1
    assert tot["memory_shortfalls_arm_c"] > 0

    # Guard player-facing docs (README + PRESENTATION) against stale sweep drift (N1)
    arm_c_gain = summary["adaptive_gain"]["C"]
    arm_b_gain = summary["adaptive_gain"]["B"]
    delta_abs = f"{abs(arm_c_gain['v2_lead_delta_vs_b']):.2f}"
    c_lead = f"{arm_c_gain['v2_lead_steps_mean']:.2f}"
    b_lead = f"{arm_b_gain['v2_lead_steps_mean']:.2f}"
    for doc_name in ("README.md", "docs/PRESENTATION.md"):
        doc_text = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
        assert delta_abs in doc_text, f"Stale delta in {doc_name}: expected {delta_abs}"
        assert c_lead in doc_text, f"Stale Arm C lead in {doc_name}: expected {c_lead}"
        assert b_lead in doc_text, f"Stale Arm B lead in {doc_name}: expected {b_lead}"
