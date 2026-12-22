"""Integrity test: docs/METRICS.md matches out/summary.json and carries honesty banner."""

from __future__ import annotations

import json
import re

from watchtower.config import REPO_ROOT
from watchtower.harness.report import HONESTY_BANNER


def test_docs_match_metrics_and_honesty_banner() -> None:
    summary_path = REPO_ROOT / "out" / "summary.json"
    metrics_md_path = REPO_ROOT / "docs" / "METRICS.md"
    assert summary_path.exists(), "out/summary.json not generated yet"
    assert metrics_md_path.exists(), "docs/METRICS.md not generated yet"

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    md = metrics_md_path.read_text(encoding="utf-8")

    # Verbatim honesty banner required by Section 1.5.4
    assert HONESTY_BANNER in md

    # Verify Arm C mean values in table match summary.json to 2 decimal places
    arm_c = summary["per_arm"]["C"]["metrics"]
    for key in ("stopped_before_payout", "dollar_protected", "false_alerts", "false_blocks", "lead_steps_median", "trace_coverage_pct"):
        expected = f"{arm_c[key]['mean']:.2f}"
        assert re.search(rf"\b{re.escape(expected)}\b", md), f"Expected {key}={expected} in docs/METRICS.md"

    # Assert Arm C >= Arm A on stopped_before_payout and false_blocks <= Arm A
    arm_a = summary["per_arm"]["A"]["metrics"]
    assert arm_c["stopped_before_payout"]["mean"] >= arm_a["stopped_before_payout"]["mean"]
    assert arm_c["false_blocks"]["mean"] <= arm_a["false_blocks"]["mean"]
