"""UI content, disclosure, title-dedup, link integrity, event labels, and repo-wide style tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = ROOT / "static" / "index.html"
STYLES_CSS = ROOT / "static" / "styles.css"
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


def test_honesty_strip_removed_and_single_disclosure() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    css = STYLES_CSS.read_text(encoding="utf-8")
    assert "honesty-strip" not in html
    assert "honesty-strip" not in css
    assert html.count("policy points") == 1
    assert "no real PII" not in html
    assert "not real customer records" not in html
    assert (
        "All events are scripted and seeded. Scores are policy points on those streams, not calibrated probabilities."
        in html
    )


def test_titles_not_duplicated() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    h1_line = "<h1>ATO Watchtower: Multi-Step Account Takeover Detection</h1>"
    assert html.count(h1_line) == 1

    sub_m = re.search(r'<p class="subtitle">([^<]+)</p>', html)
    assert sub_m, "Missing header subtitle"
    subtitle = sub_m.group(1).strip()
    assert subtitle == "Five fraud agents share one memory across logins, devices, and resets, connect the clues, and explain every decision in one sentence."
    assert html.count(subtitle) == 1

    h2_m = re.search(r'<h2 id="heading-home">([^<]+)</h2>', html)
    assert h2_m, "Missing heading-home"
    heading = h2_m.group(1).strip()
    assert heading == "Watch what the agents remember, and why each decision fired"
    assert "Watchtower" not in heading

    meta = "Multi-agent fraud detection with governed shared memory."
    assert html.count(meta) == 1
    assert subtitle not in meta and meta not in subtitle


def test_index_html_hash_links_and_default_home() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    for href in re.findall(r'href="#([^"]+)"', html):
        if href in ("home", "replay", "traces", "memory", "learning", "federation", "benchmark", "architecture"):
            assert f"tab-{href}" in ids, f"Missing tab panel for #{href}"
        else:
            assert href in ids, f"Broken in-page anchor: #{href}"

    js = APP_JS.read_text(encoding="utf-8")
    assert 'switchTab(location.hash.replace("#", "") || "replay")' in js


def test_prompt10_console_surface_clean_and_slim_nav() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    # Slim top nav has exactly 5 links
    nav_m = re.search(r'<nav class="tabs"[^>]*>(.*?)</nav>', html, flags=re.DOTALL)
    assert nav_m, "Missing main tabs nav"
    nav_links = re.findall(r'<a\b[^>]*class="tab[^"]*"[^>]*>([^<]+)</a>', nav_m.group(1))
    assert nav_links == ["Console", "Traces", "Federation", "Benchmark", "Docs"]

    # Prompt 10 + 12 interactive elements present
    for elem_id in (
        "btn-demo-60s",
        "agent-inspector",
        "clients-strip",
        "verdict-panel",
        "demo-stepper",
        "fed-exec-panel",
        "btn-run-langgraph",
        "btn-run-autogen",
        "btn-run-crewai",
        "btn-agent-run-alone",
        "btn-verdict-explain",
        "mobile-agent-list",
    ):
        assert f'id="{elem_id}"' in html, f"Missing interactive element #{elem_id}"

    # No raw debug tokens visible inside the console shell before user opens raw expanders
    shell_m = re.search(r'<div class="console-shell">(.*?)<!-- 6-BEAT DEMO STEPPER -->', html, flags=re.DOTALL)
    assert shell_m, "Missing console-shell block"
    without_details = re.sub(r"<details\b[^>]*>.*?</details>", "", shell_m.group(1), flags=re.DOTALL)
    for banned in ("vel_5m", "sim_swap_detected", "new_device_seen", "acct_sim", "acct_poison", "evt_", "mem_", "dec_C_", "sql:q"):
        assert banned not in without_details, f"Banned debug token on initial console surface: {banned}"

    # No "How to read a card" clutter inside Traces
    assert "How to read a card" not in html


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


def test_zero_em_dashes_repo_wide() -> None:
    exts = {".md", ".html", ".js", ".mjs", ".py", ".yml", ".yaml", ".sh", ".css", ".ts"}
    roots = [
        ROOT / "README.md",
        ROOT / "docs",
        ROOT / "static",
        ROOT / "src",
        ROOT / "tests",
        ROOT / "scripts",
        ROOT / "e2e",
        ROOT / ".github",
    ]
    offenders: list[str] = []
    for r in roots:
        files = (
            [r]
            if r.is_file()
            else [p for p in r.rglob("*") if p.is_file() and "node_modules" not in p.parts and ".venv" not in p.parts]
        )
        for f in files:
            if f.suffix in exts and "\u2014" in f.read_text(encoding="utf-8"):
                offenders.append(str(f.relative_to(ROOT)))
    assert not offenders, f"Found em dash (U+2014) in: {offenders}"


def test_prose_semicolon_density_repo_wide() -> None:
    # HTML visible text
    html = INDEX_HTML.read_text(encoding="utf-8")
    stripped = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", html, flags=re.DOTALL | re.IGNORECASE)
    visible = re.sub(r"<[^>]+>", " ", stripped)
    limit = len(visible) // 1000 + 1
    assert visible.count(";") <= limit, f"Too many prose semicolons in static/index.html: {visible.count(';')} > {limit}"

    # README + docs/*.md
    md_files = [ROOT / "README.md"] + sorted((ROOT / "docs").glob("*.md"))
    for f in md_files:
        text = f.read_text(encoding="utf-8")
        no_code = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
        lim = len(no_code) // 1000 + 1
        assert no_code.count(";") <= lim, f"Too many prose semicolons in {f.relative_to(ROOT)}: {no_code.count(';')} > {lim}"
        for ln in no_code.splitlines():
            if ln.lstrip().startswith("#"):
                assert ";" not in ln, f"Semicolon in heading in {f.relative_to(ROOT)}: {ln}"


def test_no_thick_side_borders() -> None:
    for p in (STYLES_CSS, INDEX_HTML, APP_JS):
        text = p.read_text(encoding="utf-8")
        bad = re.findall(r"border-(?:left|right)\s*:\s*([2-9]|\d{2,})px", text, flags=re.IGNORECASE)
        assert not bad, f"Thick decorative side border found in {p.name}: {bad}"


def test_single_color_system_no_stray_hex_after_root() -> None:
    css = STYLES_CSS.read_text(encoding="utf-8")
    _, after_root = css.split("}", 1)
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", after_root), "Found stray hex color after :root in styles.css"
    assert "rgb(" not in after_root.lower() and "hsl(" not in after_root.lower()


def test_border_radius_discipline() -> None:
    css = STYLES_CSS.read_text(encoding="utf-8")
    for m in re.finditer(r"border-radius\s*:\s*(\d+)px", css):
        val = int(m.group(1))
        assert val <= 6 or val == 999, f"Disallowed border-radius {val}px in styles.css"


def test_no_box_shadow_in_css() -> None:
    css = STYLES_CSS.read_text(encoding="utf-8")
    for ln in css.splitlines():
        if "box-shadow" in ln and "none" not in ln:
            raise AssertionError(f"Disallowed box-shadow in styles.css: {ln}")


def test_no_emoji_in_ui_sources() -> None:
    emoji_rx = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
    for p in (INDEX_HTML, APP_JS):
        assert not emoji_rx.search(p.read_text(encoding="utf-8")), f"Found emoji in {p.name}"
