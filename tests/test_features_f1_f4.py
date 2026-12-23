"""Tests covering F1 (interactive feedback/propose/approve), F2 (S9 promo ring + SVG), F3 (intel gate + offline recall + docs), and F4 (case timeline API)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from watchtower.config import REPO_ROOT, load_settings
from watchtower.db import Database
from watchtower.scenarios.s9 import run_s9
from watchtower.web import main as web_main

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import intel_refresh  # noqa: E402


def _seed_temp_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "case.db"
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": db_path}))
    db.init_schema()
    db.insert_events([
        {
            "event_id": "evt_7_00001",
            "seed": 7,
            "seq": 1,
            "ts": "2026-11-07T01:00:00Z",
            "account_id": "acct_0001",
            "channel": "login",
            "event_type": "login_fail",
            "device_id": "dev_0001",
            "ip": "10.0.0.1",
            "geo": "US-NY",
            "amount": 0.0,
            "payload_text": "failed login attempt 1",
            "is_planted_ato": 0,
            "planted_group": None,
            "benign_group": None,
        }
    ])
    db.close()
    return db_path


def test_f1_interactive_learning_loop_and_rejections(tmp_path: Path, monkeypatch) -> None:
    db_path = _seed_temp_db(tmp_path)
    monkeypatch.setattr(web_main, "_resolve_case_db", lambda: db_path)
    client = TestClient(web_main.app)

    # 1. Forged feedback (agent self-confirmation) rejected
    bad_fb = client.post(
        "/api/feedback",
        json={"event_id": "evt_7_00001", "account_id": "acct_0001", "outcome": "confirmed_fraud", "strength": "strong", "actor": "login_agent"},
    )
    assert bad_fb.status_code == 400

    # 2. Valid analyst feedback accepted
    ok_fb = client.post(
        "/api/feedback",
        json={"event_id": "evt_7_00001", "account_id": "acct_0001", "outcome": "confirmed_fraud", "strength": "strong", "actor": "analyst_ui"},
    )
    assert ok_fb.status_code == 200
    fb_id = ok_fb.json()["feedback_id"]

    # 3. Missing feedback_ids refused
    bad_prop = client.post("/api/learning/propose", json={"feedback_ids": []})
    assert bad_prop.status_code == 400

    # 4. Propose valid candidate
    prop = client.post("/api/learning/propose", json={"feedback_ids": [fb_id], "seed": 7})
    assert prop.status_code == 200
    cand_id = prop.json()["candidate_id"]
    assert prop.json()["status"] == "pending"

    # 5. Approve candidate runs real gate + promotes pattern
    appr = client.post(f"/api/learning/candidates/{cand_id}/approve", json={"seed": 7})
    assert appr.status_code == 200
    assert appr.json()["pattern_id"].startswith("pat_")

    # 6. Live endpoint reflects feedback, candidate, and pattern
    live = client.get("/api/learning/live")
    assert live.status_code == 200
    body = live.json()
    assert len(body["feedback"]) >= 1
    assert len(body["candidates"]) >= 1
    assert len(body["patterns"]) >= 1

    # 7. Real gate rejection on candidate with missing event citation
    bad_cand = client.post(
        "/api/learning/propose",
        json={"feedback_ids": [fb_id], "text": "No valid citation here", "evidence_event_ids": ["evt_7_99999"]},
    )
    assert bad_cand.status_code == 200
    bad_cid = bad_cand.json()["candidate_id"]
    rej = client.post(f"/api/learning/candidates/{bad_cid}/approve", json={"seed": 7})
    assert rej.status_code == 400
    assert "denied" in rej.json()["detail"].lower()


def test_f2_promo_abuse_s9_and_q9_svg() -> None:
    res = run_s9(seed=7)
    assert res["id"] == "S9"
    assert res["passed"] is True
    assert res["metrics"]["farm_accounts"] >= 5
    assert res["metrics"]["legit_flagged"] is False
    svg = res["cards"][0]["rings"][0]["svg"]
    assert "<svg" in svg and "WELCOME50" in svg
    assert (REPO_ROOT / "sql" / "queries" / "q9_promo_ring.sql").exists()


def test_f3_threat_intel_egap_gate_offline_recall_and_docs(tmp_path: Path) -> None:
    meta = {"feed": "test_feed", "retrieved_at": "2026-12-23T00:00:00Z"}
    seen: set[str] = set()

    ok, reason, _ = intel_refresh.gate_intel_item("https://phish-bad.invalid/login", seen_hashes=seen, metadata=meta)
    assert ok is True and reason == "OK"

    # Reject duplicate, private IP, reserved domain, malformed, missing metadata
    assert intel_refresh.gate_intel_item("https://phish-bad.invalid/login", seen_hashes=seen, metadata=meta)[0] is False
    assert intel_refresh.gate_intel_item("http://127.0.0.1/admin", seen_hashes=seen, metadata=meta)[1] == "PRIVATE_OR_RESERVED_HOST"
    assert intel_refresh.gate_intel_item("https://example.com/test", seen_hashes=seen, metadata=meta)[1] == "RESERVED_DOMAIN"
    assert intel_refresh.gate_intel_item("not-a-url", seen_hashes=seen, metadata=meta)[1] == "INVALID_URL_FORMAT"
    assert intel_refresh.gate_intel_item("https://ok-host.invalid/x", seen_hashes=seen, metadata={})[1] == "MISSING_METADATA"

    # Offline recall from sample file (zero network)
    sample = tmp_path / "intel_sample.json"
    sample.write_text(json.dumps({"items": [{"domain": "phish-bad.invalid", "feed": "test_feed", "retrieved_at": "2026-12-23"}]}), encoding="utf-8")
    hit = intel_refresh.match_intel("user clicked phish-bad.invalid in support ticket", sample_path=sample)
    assert hit is not None and hit["domain"] == "phish-bad.invalid"

    # Docs pin real OpenPhish ingest summary
    summary = json.loads((REPO_ROOT / "out" / "intel" / "ingest_summary.json").read_text(encoding="utf-8"))
    ext_doc = (REPO_ROOT / "docs" / "EXTERNAL-VALIDATION.md").read_text(encoding="utf-8")
    assert summary["feed"] in ext_doc
    assert f"**{summary['fetched']}**" in ext_doc
    assert f"**{summary['egap_accepted']}**" in ext_doc
    assert f"**{summary['egap_rejected']}**" in ext_doc
    assert "no redistribution" in ext_doc.lower()


def test_f4_case_timeline_api(tmp_path: Path, monkeypatch) -> None:
    db_path = _seed_temp_db(tmp_path)
    monkeypatch.setattr(web_main, "_resolve_case_db", lambda: db_path)
    client = TestClient(web_main.app)

    # Add a feedback row so timeline stitches event + feedback
    fb = client.post(
        "/api/feedback",
        json={"event_id": "evt_7_00001", "account_id": "acct_0001", "outcome": "confirmed_fraud", "strength": "strong", "actor": "analyst_ui"},
    )
    assert fb.status_code == 200

    resp = client.get("/api/cases/acct_0001")
    assert resp.status_code == 200
    data = resp.json()
    assert data["account_id"] == "acct_0001"
    assert data["node_count"] >= 2
    assert "LLM_MODE=off" in data["summary"]
    types = {n["type"] for n in data["nodes"]}
    assert "event" in types and "feedback" in types
