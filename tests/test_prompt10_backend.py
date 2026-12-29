"""Backend tests for Prompt 10 playable console endpoints and honest runtime reporting."""

from __future__ import annotations

from fastapi.testclient import TestClient

from watchtower.web.main import app


def test_agents_registry_uses_real_classes_and_mappings() -> None:
    client = TestClient(app)
    resp = client.get("/api/agents")
    assert resp.status_code == 200
    agents = resp.json()
    assert len(agents) == 5

    by_name = {a["code_name"]: a for a in agents}
    assert set(by_name) == {
        "login_agent",
        "device_agent",
        "support_agent",
        "transaction_agent",
        "lead_investigator",
    }
    assert by_name["login_agent"]["channel"] == "login"
    assert by_name["login_agent"]["federation"]["client_id"] == "claude_code"
    assert by_name["device_agent"]["channel"] == "device"
    assert by_name["device_agent"]["federation"]["client_id"] == "cursor"
    assert by_name["lead_investigator"]["federation"]["client_id"] == "watchtower_custom"
    assert by_name["support_agent"]["federation"]["internal"] is True
    assert by_name["transaction_agent"]["federation"]["internal"] is True


def test_federation_executions_and_honest_offline_runners(monkeypatch) -> None:
    monkeypatch.setenv("LLM_MODE", "off")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client = TestClient(app)
    r_exec = client.get("/api/100x/federation/executions")
    assert r_exec.status_code == 200
    data = r_exec.json()
    assert set(data["frameworks"]) == {"langgraph", "autogen", "crewai"}
    assert data["frameworks"] == {"langgraph": "available", "autogen": "available", "crewai": "available"}

    # Under Prompt 12 L3, missing LLM env returns HTTP 502 with explicit error (zero canned output)
    r_ag = client.post("/api/100x/federation/run/autogen", json={"case_id": "test_ag_01"})
    assert r_ag.status_code == 502
    assert r_ag.json()["status"] == "error"
    assert r_ag.json()["executed"] is False
    assert r_ag.json()["error"]

    r_cr = client.post("/api/100x/federation/run/crewai", json={"decision_id": "test_cr_01"})
    assert r_cr.status_code == 502
    assert r_cr.json()["status"] == "error"
    assert r_cr.json()["executed"] is False
    assert r_cr.json()["error"]


def test_demo_run_six_beats_with_memory_wipe_flip_and_live_state() -> None:
    client = TestClient(app)
    r_demo = client.post("/api/100x/demo/run")
    assert r_demo.status_code == 200
    demo = r_demo.json()
    beats = demo["beats"]
    assert len(beats) == 6
    assert [b["beat"] for b in beats] == [1, 2, 3, 4, 5, 6]
    assert beats[0]["verdict"] == "ALLOW"
    assert beats[1]["verdict"] == "BLOCK"
    assert beats[2]["verdict"] == "QUARANTINED"
    assert beats[3]["verdict"] == "DENY"
    # Beat 5: memory wiped -> weaker verdict than BLOCK
    assert beats[4]["verdict"] != "BLOCK"
    assert beats[4]["event"]["memory_active"] is False
    # Beat 6: memory restored -> BLOCK again
    assert beats[5]["verdict"] == "BLOCK"
    assert beats[5]["event"]["memory_active"] is True

    r_state = client.get("/api/live/state")
    assert r_state.status_code == 200
    snap = r_state.json()
    assert snap["stopped_amount_usd"] > 0
    assert snap["decisions_by_verdict"]["BLOCK"] >= 2
    assert set(snap["frameworks"]) == {"langgraph", "autogen", "crewai"}


def test_memory_clear_restore_validation_and_roundtrip() -> None:
    client = TestClient(app)
    assert client.post("/api/live/memory/clear", json={}).status_code == 400
    assert client.post("/api/live/memory/restore", json={}).status_code == 400

    r_clear = client.post("/api/live/memory/clear", json={"account": "acct_mem_test"})
    assert r_clear.status_code == 200
    assert r_clear.json()["memory_wiped"] is True

    r_rest = client.post("/api/live/memory/restore", json={"account": "acct_mem_test"})
    assert r_rest.status_code == 200
    assert r_rest.json()["memory_wiped"] is False
