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

    # OSSF Scorecard (live published summary)
    sc = _load("out/scores/scorecard_summary.json")
    assert f"**{sc['aggregate']} / 10**" in text
    assert f"Security-Policy {sc['checks']['Security-Policy']}" in text
    assert f"SAST {sc['checks']['SAST']}" in text
    assert f"Token-Permissions {sc['checks']['Token-Permissions']}" in text
    assert f"Pinned-Dependencies {sc['checks']['Pinned-Dependencies']}" in text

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

    # Mandatory footnote present
    assert "Scores we knowingly don't hold" in text
