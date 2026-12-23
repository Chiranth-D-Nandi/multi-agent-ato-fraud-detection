"""Pin docs/EXTERNAL-VALIDATION.md numbers and required disclosures to out/external/*.json."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "out" / "external"
DOC = ROOT / "docs" / "EXTERNAL-VALIDATION.md"


def _load(name: str) -> dict:
    path = EXT / name
    assert path.exists(), f"Missing external validation artifact: {path}"
    return json.loads(path.read_text(encoding="utf-8"))


def test_external_validation_docs_match_jsons() -> None:
    text = DOC.read_text(encoding="utf-8")
    cc = _load("cc2026_validation.json")
    rings = _load("paysim_rings.json")
    drift = _load("paysim_drift.json")

    # Required honesty disclosures and licenses
    assert "approximated" in text.lower()
    assert "excluded" in text.lower() and "oldbalanceOrg" in text and "newbalanceDest" in text
    assert "CC0-1.0" in text
    assert "CC BY-SA 4.0" in text
    assert "Lopez-Rojas" in text
    assert cc["sha256"] in text
    assert rings["sha256"] in text

    # CC2026 figures
    ev = cc["arm_c_transfer_eval"]
    assert f"{cc['row_count']:,}" in text
    assert f"{cc['class_counts']['ato_labeled_rows']}" in text
    assert f"{ev['ato_allow']}" in text
    assert f"{ev['ato_step_up']}" in text
    assert f"{ev['ato_block']}" in text
    assert f"{ev['ato_recall_step_up_or_block']:.4f}" in text
    assert f"{ev['ato_recall_block_only']:.4f}" in text
    assert f"{ev['legit_false_block_rate']:.4f}" in text

    # PaySim ring figures
    assert f"{rings['row_count']:,}" in text
    assert f"{rings['rows_in_ring_window']:,}" in text
    assert f"{rings['rings_found']:,}" in text
    assert f"{rings['rings_with_fraud']:,}" in text
    assert f"{rings['label_purity_ring_has_fraud']:.4f}" in text
    assert str(rings["max_ring_members"]) in text
    assert f"{rings['mean_ring_members']:.2f}" in text

    # PaySim drift figures
    cw = drift["control_window"]
    sw = drift["shift_window"]
    assert f"**{cw['alerts_fired']}**" in text
    assert f"**{sw['alerts_fired']}**" in text
    assert f"{cw['features']['txns_per_day']['psi']:.4f}" in text
    assert f"{sw['features']['txns_per_day']['psi']:.4f}" in text
    assert f"{sw['features']['txns_per_day']['rel_delta']:.4f}" in text

    # P4 Fairness slice audit figures + required disclosures
    fair = _load("cc2026_fairness.json")
    assert "synthetic" in text.lower()
    assert "not a fairness certification" in text.lower().replace("*", "")
    assert "small slice" in text.lower()
    assert f"n={fair['total_ato_n']}" in text
    for dim, ddata in fair["dimensions"].items():
        assert f"{ddata['recall_delta_max_minus_min']:.4f}" in text, f"Missing recall delta for {dim}"
        assert f"{ddata['false_block_rate_delta_max_minus_min']:.4f}" in text, f"Missing FBR delta for {dim}"
        for sl in ddata["slices"]:
            assert f"{sl['n']:,}" in text, f"Missing slice n for {dim}/{sl['slice']}"
            assert f"{sl['ato_n']}" in text, f"Missing slice ato_n for {dim}/{sl['slice']}"
            assert f"{sl['recall_step_up_or_block']:.4f}" in text, f"Missing recall for {dim}/{sl['slice']}"
            assert f"{sl['false_block_rate']:.4f}" in text, f"Missing FBR for {dim}/{sl['slice']}"
