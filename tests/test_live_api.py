"""Tests for live real-time FastAPI endpoints (Vercel + Render + Neon stack)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from watchtower.web.main import app


def test_live_state_and_event_pipeline() -> None:
    client = TestClient(app)
    r_state = client.get("/api/live/state")
    assert r_state.status_code == 200
    body = r_state.json()
    assert "backend" in body

    r_ev = client.post(
        "/api/live/event",
        json={
            "account": "acct_test_live",
            "device": "dev_test_live",
            "sim": "sim_test_live",
            "amount": 1500.0,
            "geo": "US",
            "sim_changed": False,
            "new_device": False,
        },
    )
    assert r_ev.status_code == 200
    ev = r_ev.json()
    assert ev["account"] == "acct_test_live"
    assert ev["vel_5m"] >= 1
    assert ev["verdict"] in {"ALLOW", "STEP_UP", "BLOCK", "QUARANTINED"}


def test_live_attack_triggers() -> None:
    client = TestClient(app)
    r_sim = client.post("/api/live/attack/sim_swap")
    assert r_sim.status_code == 200
    assert r_sim.json()["final"]["verdict"] == "BLOCK"

    r_poi = client.post("/api/live/attack/poisoning")
    assert r_poi.status_code == 200
    assert r_poi.json()["final"]["verdict"] == "QUARANTINED"

    r_leak = client.post("/api/live/attack/leakage")
    assert r_leak.status_code == 200
    assert r_leak.json()["result"]["leakage_rate"] == 0.0
    assert r_leak.json()["final"]["verdict"] == "DENY"

    r_bad = client.post("/api/live/attack/unknown")
    assert r_bad.status_code == 400
