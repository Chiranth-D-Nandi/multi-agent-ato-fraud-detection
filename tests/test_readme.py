"""Automated README traceability, structure, link, and honesty checks (Section D)."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"


def _readme_text() -> str:
    return README.read_text(encoding="utf-8")


def _load_json(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def test_readme_headline_traceability() -> None:
    text = _readme_text()
    summary = _load_json("out/summary.json")
    arm_a = summary["per_arm"]["A"]["metrics"]
    arm_c = summary["per_arm"]["C"]["metrics"]

    dollars = f"${arm_c['dollar_protected']['mean']:,.2f}"
    assert dollars in text.replace("\\$", "$"), f"Missing {dollars}"

    stopped_int = int(round(arm_c["stopped_before_payout"]["mean"]))
    assert f"{stopped_int}/{stopped_int}" in text or f"{arm_c['stopped_before_payout']['mean']:.2f} / {stopped_int}" in text
    assert f"{arm_c['lead_steps_median']['mean']:.2f}" in text
    assert f"{arm_a['lead_steps_median']['mean']:.2f}" in text
    assert f"{summary['n_seeds']} seeds" in text

    sc = _load_json("out/scores/scorecard_summary.json")
    agg = sc.get("aggregate_after") or sc["aggregate"]
    assert f"{agg:.1f} / 10" in text


def test_readme_temporal_figures_match_doc() -> None:
    text = _readme_text()
    temporal = (ROOT / "docs" / "TEMPORAL_EVALUATION.md").read_text(encoding="utf-8")
    for fig in ("11.40", "23.42", "12.02"):
        assert fig in temporal, f"Missing {fig} in docs/TEMPORAL_EVALUATION.md"
        assert fig in text, f"Missing {fig} in README.md"


def test_readme_section_order() -> None:
    text = _readme_text()
    markers = [
        "# ATO Watchtower",
        "## For judges: 5-minute tour",
        "## Where each rubric criterion is proved",
        "## Results",
        "./setup.sh",
        "## License",
    ]
    positions = [text.index(m) for m in markers]
    assert positions == sorted(positions), f"Section order violated: {positions}"


def test_readme_rubric_verbatim() -> None:
    text = _readme_text()
    for label in (
        "Use of Meko (30%)",
        "Impact (25%)",
        "Technical execution (20%)",
        "Innovation (15%)",
        "Presentation (10%)",
    ):
        assert label in text, f"Missing rubric label: {label}"


def test_readme_relative_links_resolve() -> None:
    text = _readme_text()
    targets = re.findall(r"\]\(([^)]+)\)", text)
    for raw in targets:
        if raw.startswith(("http://", "https://", "#", "mailto:")):
            continue
        rel = raw.split("#", 1)[0]
        if not rel:
            continue
        assert (ROOT / rel).exists(), f"Broken README relative link/image: {raw}"


def test_readme_forbidden_strings_absent() -> None:
    low = _readme_text().lower()
    for bad in (
        "kumbuka",
        "tripwire",
        "payee",
        "hjfg",
        "youtube.com",
        "youtu.be",
        "streamlit.app",
        "demo_video.mp4",
        "real user data",
        "coming soon",
        "will be added",
    ):
        assert bad not in low, f"Forbidden string in README.md: {bad}"


def test_readme_meko_foregrounded() -> None:
    text = _readme_text()
    assert "MEKO-USAGE.md" in text
    assert "two-datapack" in text.lower() or "signals + patterns datapacks" in text.lower()


def test_readme_judging_focus_verbatim() -> None:
    text = _readme_text()
    assert "can a judge who has never seen the system explain one decision from its trace within 2 minutes?" in text
