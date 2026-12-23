"""Pin docs/SCOREBOARD.md numbers to committed JSON artifacts under out/scores/, out/external/, out/sessions/, out/perf/."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "SCOREBOARD.md"


def _load(rel: str) -> dict:
    p = ROOT / rel
    assert p.exists(), f"Missing score artifact: {p}"
    return json.loads(p.read_text(encoding="utf-8"))


def test_scoreboard_matches_committed_scores() -> None:
    text = DOC.read_text(encoding="utf-8")

    # Coverage
    cov = _load("out/scores/coverage.json")
    assert f"**{cov['line_coverage_pct']}%**" in text
    assert f"`{cov['statements']}` stmts" in text
    assert f"`{cov['missed']}` miss" in text
    assert f"--cov-fail-under={cov['ratchet_fail_under_pct']}" in text

    # Bandit
    bandit = _load("out/scores/bandit_summary.json")
    assert f"{bandit['high']} HIGH / {bandit['medium']} MEDIUM / {bandit['low']} LOW" in text

    # pip-audit
    pa = _load("out/scores/pip_audit_summary.json")
    assert f"**{pa['vulnerabilities_found']} CVEs**" in text
    assert f"`{pa['packages_scanned']}` pkgs" in text

    # External validation & fairness
    cc = _load("out/external/cc2026_validation.json")
    assert f"{cc['arm_c_transfer_eval']['ato_recall_step_up_or_block']:.4f}" in text
    assert f"{cc['arm_c_transfer_eval']['legit_false_block_rate']:.4f}" in text

    rings = _load("out/external/paysim_rings.json")
    assert f"{rings['rings_found']:,}" in text
    assert f"{rings['label_purity_ring_has_fraud']:.4f}" in text

    fair = _load("out/external/cc2026_fairness.json")
    for dim in ("customer_gender", "customer_age_band", "customer_state_grouped"):
        dd = fair["dimensions"][dim]
        assert f"{dd['recall_delta_max_minus_min']:.4f}" in text
        assert f"{dd['false_block_rate_delta_max_minus_min']:.4f}" in text

    # Shortfalls & Lighthouse
    sess = _load("out/sessions/summary_sessions.json")
    assert f"{sess['totals']['memory_shortfalls_arm_c']:,}" in text

    lh = _load("audit/lighthouse_phase4.json")["scores"]
    assert f"{lh['performance']:.2f}" in text
    assert f"{lh['accessibility']:.2f}" in text
    assert f"{lh['best-practices']:.2f}" in text
    assert f"{lh['seo']:.2f}" in text

    # OSSF Scorecard (live published summary — after Dependabot jump 5.1 -> 6.0)
    sc = _load("out/scores/scorecard_summary.json")
    after_checks = sc.get("checks_after") or sc["checks"]
    agg = sc.get("aggregate_after") or sc["aggregate"]
    assert f"**{agg:.1f} / 10**" in text
    assert f"Dependency-Update-Tool {after_checks['Dependency-Update-Tool']}" in text
    assert f"Security-Policy {after_checks['Security-Policy']}" in text
    assert f"SAST {after_checks['SAST']}" in text
    assert f"Token-Permissions {after_checks['Token-Permissions']}" in text
    assert f"Pinned-Dependencies {after_checks['Pinned-Dependencies']}" in text

    # CodeQL (honest status — never assert 0 unless API/page actually returned 0)
    cq = _load("out/scores/codeql_summary.json")
    assert cq["status"] == "completed_success"
    assert "401" in text

    # Fuzz, fault-injection, mypy, and OpenPhish intel
    fz = _load("out/scores/fuzz_summary.json")
    assert f"{fz['properties']} properties / {fz['examples_total']} examples" in text
    flt = _load("out/scores/fault_summary.json")
    assert f"{flt['scenarios_tested']} fail-safe scenarios" in text
    mp = _load("out/scores/mypy_summary.json")
    assert f"{mp['governance_core_errors']} core / {mp['baseline_errors']} baseline errors" in text
    intel = _load("out/intel/ingest_summary.json")
    assert f"{intel['fetched']} fetched / {intel['egap_accepted']} accepted / {intel['egap_rejected']} rejected" in text

    # Determinism double-run & scoped mutation check
    det = _load("out/scores/determinism_summary.json")
    assert det["all_identical"] is True
    assert f"Deterministic ({len(det['seeds_checked'])}/{len(det['seeds_checked'])} seeds)" in text
    mut = _load("out/scores/mutation_summary.json")
    assert f"{mut['killed']}/{mut['evaluated']} killed ({mut['kill_rate_pct']:.1f}%, {mut['survived']} survived, {mut['skipped']} skipped)" in text

    # Mandatory footnote present
    assert "Scores we knowingly don't hold" in text
