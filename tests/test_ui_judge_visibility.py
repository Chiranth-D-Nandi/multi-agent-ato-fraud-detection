"""Tests for UI Judge Visibility deliverables (Federation, Pareto, Fork, Flow SVG, Scrubber, Injections)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from watchtower.web.main import app

ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = ROOT / "static" / "index.html"
APP_JS = ROOT / "static" / "app.js"
STYLES_CSS = ROOT / "static" / "styles.css"


def test_ui_visibility_elements_present() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    js = APP_JS.read_text(encoding="utf-8")
    css = STYLES_CSS.read_text(encoding="utf-8")

    # 1. Federation tab + one-click link from home
    assert 'id="tab-federation"' in html
    assert 'href="#federation"' in html
    assert 'id="federation-clients-table"' in html
    assert 'id="btn-fed-handshake"' in html
    assert 'id="btn-fed-conflict"' in html
    assert 'id="btn-fed-swap"' in html
    assert 'id="btn-fed-export"' in html
    assert "renderFederation" in js

    # 2. Pareto plot in Benchmark tab
    assert 'id="pareto-chart"' in html
    assert "renderParetoChart" in js

    # 3. Fork-and-rerun on decision cards
    assert "Fork this decision" in js
    assert "/api/100x/fork" in js

    # 4. Animated memory flow SVG
    assert 'id="memory-flow-svg"' in html
    assert "pulseMemoryFlow" in js
    assert "@keyframes flowPulse" in css

    # 5. Trace scrubber slider
    assert 'id="trace-scrubber"' in html
    assert 'id="scrubber-diff"' in html

    # 6. Prominent Failure Injection buttons
    assert "Inject poisoning attack" in html
    assert "Inject leakage attempt" in html
    assert "Inject context rot" in html


def test_federation_and_fork_api_endpoints() -> None:
    client = TestClient(app)

    r_fed = client.get("/api/100x/federation")
    assert r_fed.status_code == 200
    data = r_fed.json()
    assert len(data["clients"]) >= 3
    assert set(data["frameworks"]) >= {"langgraph", "autogen", "crewai"}

    r_hs = client.post("/api/100x/federation/handshake", json={"sender": "claude_code", "receiver": "watchtower_custom"})
    assert r_hs.status_code == 200
    assert r_hs.json()["handshake"]["items_sent"] >= 1

    r_cf = client.post(
        "/api/100x/federation/conflict",
        json={"client_id": "cursor", "key": "acct_0001", "value": "conflict_val_test"},
    )
    assert r_cf.status_code == 200
    assert r_cf.json()["status"] == "conflict_queued"

    r_ex = client.get("/api/100x/federation/export")
    assert r_ex.status_code == 200
    assert "clients" in r_ex.json()

    r_fork = client.post(
        "/api/100x/fork",
        json={
            "decision_id": "dec_test_fork",
            "original_verdict": "BLOCK",
            "orig_sim_changed": True,
            "orig_vel_5m": 5,
            "orig_new_device": True,
            "sim_changed": False,
            "vel_5m": 1,
            "new_device": True,
        },
    )
    assert r_fork.status_code == 200
    f = r_fork.json()
    assert f["original"]["verdict"] == "BLOCK"
    assert f["forked"]["verdict"] == "ALLOW"
    assert f["changed"] is True
