"""Prompt 12 (Lion Standard) verification tests: L1-L6 contracts."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from watchtower.core100x.domain_eval import detect_sim_swap_ato
from watchtower.core100x.sql_hybrid import HybridSQLContext
from watchtower.web.frameworks import run_langgraph_adjudication
from watchtower.web.main import app

ROOT = Path(__file__).resolve().parents[1]


def test_health_exposes_llm_state_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MODE", "on")
    monkeypatch.setenv("LLM_API_KEY", "sk-secret-test-value-never-leak")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    client = TestClient(app)
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["llm_mode"] == "on"
    assert body["llm_model"] == "gpt-4o-mini"
    assert body["llm_configured"] is True
    assert "sk-secret" not in json.dumps(body)


@pytest.mark.parametrize(
    "agent_name",
    ["login_agent", "device_agent", "support_agent", "transaction_agent", "lead_investigator"],
)
def test_agent_lab_all_five_agents_and_variation(agent_name: str) -> None:
    client = TestClient(app)
    r1 = client.post(f"/api/agents/{agent_name}/test", json={"scenario_id": "S1"})
    r2 = client.post(f"/api/agents/{agent_name}/test", json={"scenario_id": "S2"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    b1, b2 = r1.json(), r2.json()
    assert b1["execution_id"].startswith("agt_")
    assert b1["execution_id"] != b2["execution_id"]
    assert b1["input_summary"] != b2["input_summary"]
    assert b1["agent"] == agent_name
    assert isinstance(b1["signals_human"], list) and len(b1["signals_human"]) >= 1
    assert b1["duration_ms"] >= 0


def test_agent_lab_unknown_agent_404() -> None:
    client = TestClient(app)
    r = client.post("/api/agents/does_not_exist/test", json={"scenario_id": "S1"})
    assert r.status_code == 404


def test_langgraph_real_sql_and_parity() -> None:
    from datetime import UTC, datetime

    sql = HybridSQLContext()
    now = datetime.now(UTC)
    for i in range(3):
        sql.ingest_txn(
            account="acct_lg_sql",
            device=f"dev_{i}",
            sim=f"sim_{i}",
            amount=1000.0 + i * 100,
            geo="US",
            ts=now,
            txn_id=f"txn_lg_{i}",
        )
    res = run_langgraph_adjudication(
        account="acct_lg_sql",
        sim_changed=True,
        vel_5m=3,
        new_device=True,
        sql_ctx=sql,
        use_mcp_session=False,
    )
    assert res["status"] == "ok"
    assert res["executed"] is True
    assert res["sql_metrics"]["vel_5m"] == 3
    assert res["sql_metrics"]["distinct_devices"] == 3
    expected = detect_sim_swap_ato(sim_changed=True, vel_5m=3, new_device=True)
    assert res["verdict"] == expected["verdict"]
    assert res["score"] == expected["score"]


def test_explain_missing_env_returns_502_no_canned_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MODE", "off")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    client = TestClient(app)
    r = client.post("/api/explain", json={"verdict": "BLOCK", "evidence": ["sim_swap_detected"]})
    assert r.status_code == 502
    assert "LLM_MODE=on" in r.json()["error"]


def test_explain_real_http_shape_tokens_verdict_unchanged_and_502_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MODE", "on")
    monkeypatch.setenv("LLM_API_KEY", "test-key-mock")
    monkeypatch.setenv("LLM_MODEL", "gpt-test-model")
    monkeypatch.setenv("LLM_BASE_URL", "https://llm.example.test/v1")

    seen_payloads: list[dict[str, Any]] = []

    def _fake_post(url: str, *, json: dict[str, Any], headers: dict[str, str], timeout: float) -> httpx.Response:
        seen_payloads.append({"url": url, "json": json, "headers": headers})
        user_msg = json["messages"][1]["content"]
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": f"Grounded analysis based on: {user_msg[:60]}"}}],
                "usage": {"prompt_tokens": 42, "completion_tokens": 17},
            },
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", _fake_post)
    client = TestClient(app)
    r1 = client.post("/api/explain", json={"verdict": "BLOCK", "evidence": ["amount=3250", "sim_swap"]})
    r2 = client.post("/api/explain", json={"verdict": "ALLOW", "evidence": ["amount=45", "known_device"]})
    assert r1.status_code == 200 and r2.status_code == 200
    d1, d2 = r1.json(), r2.json()
    assert seen_payloads[0]["url"] == "https://llm.example.test/v1/chat/completions"
    assert seen_payloads[0]["json"]["temperature"] == 0
    assert d1["model"] == "gpt-test-model"
    assert d1["tokens_in"] == 42 and d1["tokens_out"] == 17
    assert d1["verdict"] == "BLOCK"
    assert d2["verdict"] == "ALLOW"
    assert d1["text"] != d2["text"]

    # Provider error -> HTTP 502 with actual error surfaced
    def _fail_post(url: str, **kwargs: Any) -> httpx.Response:
        req = httpx.Request("POST", url)
        raise httpx.HTTPStatusError("upstream 500 boom", request=req, response=httpx.Response(500, request=req))

    monkeypatch.setattr(httpx, "post", _fail_post)
    rf = client.post("/api/explain", json={"verdict": "BLOCK", "evidence": ["x"]})
    assert rf.status_code == 502
    assert "500" in rf.json()["error"]


def test_l6_banned_strings_absent_from_src_and_ui() -> None:
    banned_src = [
        "3 rapid failed-login bursts preceded session takeover",
        "consensus BLOCK logged with zero conflicting writes",
        "verified SIM swap, new handset, and 3 rapid attempts",
        '"sql_ok": True',
        "patterns_active",
        "DeterministicWatchtowerModel",
        "DeterministicCrewLLM",
    ]
    offenders: list[str] = []
    for p in (ROOT / "src").rglob("*.py"):
        txt = p.read_text(encoding="utf-8")
        for b in banned_src:
            if b in txt:
                offenders.append(f"{p.relative_to(ROOT)}: {b}")
    assert not offenders, f"Banned L6 strings in src/: {offenders}"

    # Banned words in judge-facing UI files (exact phrases)
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    html_visible = re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", html, flags=re.DOTALL))
    for phrase in ("not connected", "offline rule", "deterministic simulator"):
        assert phrase not in html_visible.lower(), f"Banned UI phrase in index.html: {phrase}"
        assert phrase not in js.lower(), f"Banned UI phrase in app.js: {phrase}"
    assert "fw-pill online" not in html, "Bare ONLINE pill must be removed"
    assert "fw-pill online" not in js, "Bare ONLINE pill must be removed"
