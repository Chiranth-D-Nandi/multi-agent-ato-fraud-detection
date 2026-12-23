"""UI content, terminology, link integrity, event-label coverage, and style-sweep tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = ROOT / "static" / "index.html"
APP_JS = ROOT / "static" / "app.js"
REPLAY_JSON = ROOT / "dist" / "data" / "replay.json"


def _load_json(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def test_home_tab_content_and_pinned_numbers() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "<title>ATO Watchtower: Control Room</title>" in html
    assert "Account Takeover" in html
    assert "Meko" in html
    for bullet in ("Share signals", "Connect the dots", "Remember past attacks", "Explain every decision"):
        assert bullet in html, f"Missing challenge bullet: {bullet}"
    assert "CC2026" in html and "PaySim" in html
    assert "docs/HONESTY.md" in html

    # Pinned benchmark & Scorecard figures from committed JSONs
    summary = _load_json("out/summary.json")
    arm_c = summary["per_arm"]["C"]["metrics"]
    dollars = f"${arm_c['dollar_protected']['mean']:,.2f}"
    stopped_int = int(round(arm_c["stopped_before_payout"]["mean"]))
    assert f"{stopped_int}/{stopped_int}" in html
    assert dollars in html
    assert f"{arm_c['lead_steps_median']['mean']:.2f}" in html
    assert f"{summary['n_seeds']} seeds" in html

    sc = _load_json("out/scores/scorecard_summary.json")
    agg = sc.get("aggregate_after") or sc["aggregate"]
    assert f"{agg:.1f} / 10" in html


def test_index_html_hash_links_and_default_home() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    for href in re.findall(r'href="#([^"]+)"', html):
        if href in ("home", "replay", "traces", "memory", "learning", "benchmark", "architecture"):
            assert f"tab-{href}" in ids, f"Missing tab panel for #{href}"
        else:
            assert href in ids, f"Broken in-page anchor: #{href}"

    js = APP_JS.read_text(encoding="utf-8")
    assert 'switchTab(location.hash.replace("#", "") || "home")' in js


def test_all_replay_event_kinds_have_human_labels() -> None:
    if not REPLAY_JSON.exists():
        # In clean CI checkouts dist/data/replay.json is built after unit tests
        return
    replay = json.loads(REPLAY_JSON.read_text(encoding="utf-8"))
    kinds = set()
    for sc in replay.get("scenarios", []):
        for ev in sc.get("events", []):
            if ev.get("event_type"):
                kinds.add(ev["event_type"])
            if ev.get("kind"):
                kinds.add(ev["kind"])
    js = APP_JS.read_text(encoding="utf-8")
    for kind in sorted(kinds):
        assert f"{kind}:" in js or f'"{kind}":' in js, f"Event kind missing human label in static/app.js: {kind}"


def test_zero_em_dashes_in_ui_and_core_docs() -> None:
    for rel in ("static/index.html", "static/app.js", "e2e/make_og_card.mjs"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Found em dash (U+2014) in {rel}"


def test_prose_semicolon_limit_on_index_html() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    stripped = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", html, flags=re.DOTALL | re.IGNORECASE)
    visible = re.sub(r"<[^>]+>", " ", stripped)
    limit = len(visible) // 1000 + 1
    assert visible.count(";") <= limit, f"Too many prose semicolons in static/index.html: {visible.count(';')} > {limit}"
