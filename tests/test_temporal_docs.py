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
    assert tot["patterns_promoted_arm_c"] > 0
    assert tot["reuse_citations_arm_c"] >= 1
