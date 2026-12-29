"""Prompt 15 Proof-Grade Rigor verification suite (Phases 0-6)."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from watchtower.core100x.domain_eval import detect_sim_swap_ato
from watchtower.web.biometrics import BiometricsStore
from watchtower.web.capabilities import attenuate_token, mint_token, verify_token
from watchtower.web.durable_a2a import DurableHitlStore
from watchtower.web.ledger_summary import (
    DecisionLedger,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_merkle_proof,
)
from watchtower.web.main import app
from watchtower.web.rigor_proof import (
    BENCHMARK_SEEDS,
    CALIBRATION_SEEDS,
    REPLAY_SEED,
    VALIDATION_SEEDS,
    compute_shapley,
    conformal_pvalue,
    mondrian_quantile,
    score_conformal_pvalue,
)
from watchtower.web.robustness_p15 import (
    MANIPULATION_COSTS,
    compute_verdict_stability,
    find_evasion_frontier,
)

ROOT = Path(__file__).resolve().parents[1]


# ---------------- PHASE 0 & 1: SEED DISJOINTNESS & EXACT SHAPLEY ----------------
def test_phase0_seed_ranges_disjoint() -> None:
    assert set(CALIBRATION_SEEDS).isdisjoint(BENCHMARK_SEEDS)
    assert set(VALIDATION_SEEDS).isdisjoint(BENCHMARK_SEEDS)
    assert set(CALIBRATION_SEEDS).isdisjoint(VALIDATION_SEEDS)
    assert REPLAY_SEED not in CALIBRATION_SEEDS
    assert REPLAY_SEED not in VALIDATION_SEEDS


def test_phase1_shapley_efficiency_determinism_and_ordering() -> None:
    feats = {"sim_swap": 1.0, "velocity_5m": 1.0, "new_device": 1.0}
    r1 = compute_shapley(feats, verdict="BLOCK")
    r2 = compute_shapley(feats, verdict="BLOCK")
    assert r1 == r2  # exact determinism
    assert r1["method"] == "exact_enumeration"
    assert r1["evals"] == 8  # 2^3 exact coalitions
    assert abs((r1["base"] + r1["phi_sum"]) - r1["score"]) <= 1e-6

    by_feat = {a["feature"]: a["phi"] for a in r1["attributions"]}
    assert by_feat["sim_swap"] == pytest.approx(0.45, abs=1e-6)
    assert by_feat["velocity_5m"] == pytest.approx(0.35, abs=1e-6)
    assert by_feat["new_device"] == pytest.approx(0.20, abs=1e-6)
    assert r1["attributions"][0]["feature"] == "sim_swap"

    # >7 features -> antithetic permutation fallback preserves efficiency exactly
    many = {f"f_{i}": 1.0 for i in range(8)}
    many.update({"sim_swap": 1.0, "velocity_5m": 1.0})
    rp = compute_shapley(many, verdict="STEP_UP", seed=99, antithetic_pairs=16)
    assert rp["method"] == "antithetic_permutation"
    assert abs((rp["base"] + rp["phi_sum"]) - rp["score"]) <= 1e-6


def test_phase1_shapley_endpoint_404_and_explainer_cites_top_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)
    r404 = client.post("/api/explain/shapley", json={"decision_id": "dec_does_not_exist_999"})
    assert r404.status_code == 404

    rf = client.post(
        "/api/explain/shapley",
        json={"features": {"sim_swap": 1.0, "velocity_5m": 1.0, "new_device": 1.0}, "verdict": "BLOCK"},
    )
    assert rf.status_code == 200
    assert "SIM swap +0.45" in rf.json()["waterfall_text"]

    # Mock Groq transport and verify top Shapley feature label is sent to explainer prompt
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_fake_key")
    monkeypatch.setattr(
        "watchtower.web.rigor_proof.find_decision_record",
        lambda did: {"decision_id": did, "verdict": "BLOCK", "sim_changed": True, "vel_5m": 4, "new_device": True},
    )
    captured: dict[str, Any] = {}

    def _mock_post(url: str, *, json: dict[str, Any], headers: dict[str, str], timeout: float) -> httpx.Response:
        captured["user"] = json["messages"][1]["content"]
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "SIM swap was the top driver."}}], "usage": {"prompt_tokens": 20, "completion_tokens": 10}},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", _mock_post)
    rx = client.post("/api/explain", json={"decision_id": "dec_shap_mock_1", "verdict": "BLOCK", "evidence": ["sim_swap"]})
    assert rx.status_code == 200
    assert "SIM swap" in captured["user"]


# ---------------- PHASE 2: MONDRIAN CONFORMAL CALIBRATION ----------------
def test_phase2_conformal_math_report_and_validation_gate() -> None:
    assert mondrian_quantile([0.1, 0.2, 0.3, 0.4], 0.01) == 0.4  # k>n clips to n
    assert mondrian_quantile([0.1, 0.2, 0.3, 0.4, 0.5], 0.5) == 0.3
    # Conservative tie handling: >= score
    assert conformal_pvalue(0.2, [0.1, 0.2, 0.2, 0.5]) == pytest.approx(4 / 5, abs=1e-6)

    client = TestClient(app)
    r = client.get("/api/conformal/report")
    assert r.status_code == 200
    rep = r.json()
    assert rep["method"] == "mondrian_split_conformal"
    assert rep["shadow_only"] is True
    assert rep["verdicts_unchanged"] is True
    assert rep["disjoint_from_benchmark_and_replay"] is True
    assert rep["n_cal_legit"] > 100 and rep["n_cal_fraud"] > 50
    vg = rep["validation_gate"]
    assert vg["passed"] is True
    assert vg["empirical_legit_fpr"] <= vg["alpha"] + vg["tolerance"]
    assert vg["empirical_fraud_coverage"] >= (1.0 - vg["alpha"]) - vg["tolerance"]

    pv = score_conformal_pvalue(1.0)
    assert pv["shadow_only"] is True
    assert "conformal p=" in pv["label"]


# ---------------- PHASE 3: PRIVACY-PRESERVING KEYSTROKE BIOMETRICS ----------------
def test_phase3_biometrics_separation_privacy_and_errors(tmp_path: Path) -> None:
    store = BiometricsStore(db_path=tmp_path / "bio.db")
    base_samples = [
        [
            {"digraph_hash": "dg_1", "dwell_ms": 95.0 + i, "flight_pp_ms": 140.0 + i, "flight_rp_ms": 45.0, "raw_text": "SECRET_DO_NOT_STORE"},
            {"digraph_hash": "dg_2", "dwell_ms": 102.0 + i, "flight_pp_ms": 155.0 + i, "flight_rp_ms": 53.0},
        ]
        for i in range(4)
    ]

    with pytest.raises(ValueError):
        store.enroll("acct_short", base_samples[:2])

    with pytest.raises(KeyError):
        store.verify("acct_missing", base_samples[0])

    store.enroll("acct_bio_1", base_samples)
    # Privacy check: raw_text must NEVER be stored in SQLite
    with sqlite3.connect(str(tmp_path / "bio.db")) as conn:
        blob = conn.execute("SELECT profile_json FROM biometric_profiles WHERE account='acct_bio_1'").fetchone()[0]
    assert "SECRET_DO_NOT_STORE" not in blob

    same = store.verify("acct_bio_1", base_samples[0])
    imposter = store.verify(
        "acct_bio_1",
        [
            {"digraph_hash": "dg_1", "dwell_ms": 290.0, "flight_pp_ms": 480.0, "flight_rp_ms": 220.0},
            {"digraph_hash": "dg_2", "dwell_ms": 310.0, "flight_pp_ms": 510.0, "flight_rp_ms": 250.0},
        ],
    )
    assert same["role"] == "shadow_fusion_only"
    assert same["verdict_impact"] == "none"
    assert imposter["distance"] > same["distance"] * 3
    assert imposter["drift_score"] > same["drift_score"]
    assert imposter["cadence_mismatch"] is True


# ---------------- PHASE 4: MACAROON CAPABILITY TOKENS ----------------
def test_phase4_capability_tokens_tamper_expiry_and_no_widening(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_TOKEN_SECRET", "unit-test-hmac-secret-not-prod")
    root_tok = mint_token(role="billing_agent", datapack="signals", access="read", ttl_s=600, now=1000.0)
    ok = verify_token(root_tok, role="billing_agent", datapack="signals", access="read", now=1100.0)
    assert ok["allowed"] is True

    # Offline attenuation to one account + attempt to widen back to write -> DENIED
    att = attenuate_token(root_tok, {"account": "acct_0001", "access": "write"})
    widened = verify_token(att, role="billing_agent", datapack="signals", access="write", account="acct_0001", now=1100.0)
    assert widened["allowed"] is False
    assert any("access=read<req:write" in fc for fc in widened["failed_caveats"])

    # Wrong datapack -> DENIED with failed caveat
    dp_deny = verify_token(att, role="billing_agent", datapack="patterns", access="read", account="acct_0001", now=1100.0)
    assert dp_deny["allowed"] is False
    assert any("datapack=signals!=req:patterns" in fc for fc in dp_deny["failed_caveats"])

    # Expired token -> DENIED
    exp_deny = verify_token(root_tok, role="billing_agent", datapack="signals", access="read", now=2000.0)
    assert exp_deny["allowed"] is False
    assert any("expired" in fc for fc in exp_deny["failed_caveats"])

    # Tampered caveat -> signature_mismatch
    pad = "=" * (-len(root_tok) % 4)
    raw = json.loads(base64.urlsafe_b64decode(root_tok + pad).decode("utf-8"))
    raw["caveats"][0]["access"] = "write"
    tampered = base64.urlsafe_b64encode(json.dumps(raw, separators=(",", ":")).encode()).decode().rstrip("=")
    t_res = verify_token(tampered, role="billing_agent", datapack="signals", access="write", now=1100.0)
    assert t_res["allowed"] is False
    assert "signature_mismatch" in t_res["failed_caveats"]

    # HTTP 403 endpoint demo
    client = TestClient(app)
    r_mint = client.post("/api/capabilities/mint", json={"role": "billing_agent", "datapack": "signals", "access": "read"}).json()
    r_403 = client.post("/api/capabilities/verify", json={"token": r_mint["token"], "role": "billing_agent", "datapack": "patterns", "access": "write"})
    assert r_403.status_code == 403
    assert len(r_403.json()["failed_caveats"]) >= 1


# ---------------- PHASE 5: MERKLE-VERIFIABLE DECISION LEDGER ----------------
def test_phase5_merkle_domain_separation_and_inclusion_proofs(tmp_path: Path) -> None:
    # Hardcoded RFC 6962/9162 domain-separation vectors
    assert merkle_leaf_hash(b"abc") == hashlib.sha256(b"\x01abc").hexdigest()
    l_hex = merkle_leaf_hash(b"L")
    r_hex = merkle_leaf_hash(b"R")
    assert merkle_node_hash(l_hex, r_hex) == hashlib.sha256(b"\x02" + bytes.fromhex(l_hex) + bytes.fromhex(r_hex)).hexdigest()

    ledger = DecisionLedger(db_path=tmp_path / "merkle.db")
    for i in range(7):
        ledger.append(record_id=f"d_{i}", verdict="BLOCK" if i % 2 else "ALLOW", evidence=[f"e_{i}"])

    head = ledger.tree_head()
    assert head["size"] == 7
    assert head["domain_separation"] == {"leaf": "0x01", "node": "0x02"}

    # First, middle, last leaves verify cleanly
    for idx in (0, 3, 6):
        proof = ledger.inclusion_proof(idx)
        assert verify_merkle_proof(proof)["valid"] is True

        # Mutated leaf fails
        bad = {**proof, "leaf_hash": merkle_leaf_hash(b"tampered")}
        assert verify_merkle_proof(bad)["valid"] is False

    # Out-of-bounds index raises
    with pytest.raises(IndexError):
        ledger.inclusion_proof(99)

    # HTTP consistency & tree-head endpoints
    client = TestClient(app)
    assert client.get("/api/ledger/tree-head").status_code == 200
    assert client.get("/api/ledger/consistency?from=0&to=1").status_code == 200


# ---------------- PHASE 6: TIME-TRAVEL, EVASION FRONTIER & STABILITY ----------------
def test_phase6_time_travel_evasion_optimality_and_stability(tmp_path: Path) -> None:
    store = DurableHitlStore(db_path=tmp_path / "tt.db")
    thr = store.interrupt_stepup(account="acct_tt_1", thread_id="thr_tt_001", state={"account": "acct_tt_1", "sim_changed": True, "vel_5m": 4, "new_device": True})
    hist = store.get_history(thr["thread_id"])
    assert len(hist) == 3

    forked = store.fork_thread(thread_id=thr["thread_id"], checkpoint_id=hist[1]["checkpoint_id"], patch={"sim_changed": False})
    assert forked["verdict"] == "STEP_UP"
    assert forked["state"]["sim_changed"] is False
    assert forked["state"]["vel_5m"] == 4  # preserved pre-patch

    # Evasion frontier replays cleanly and matches brute force optimum
    ev = find_evasion_frontier({"sim_changed": True, "vel_5m": 4, "new_device": True, "memory_active": True, "patterns_on": True})
    cheapest = ev["cheapest_evasion"]
    assert cheapest is not None
    assert cheapest["total_cost"] == MANIPULATION_COSTS["vel_minus_2"]  # vel 4->2 costs 2
    replayed = detect_sim_swap_ato(
        sim_changed=cheapest["resulting_state"]["sim_changed"],
        vel_5m=cheapest["resulting_state"]["vel_5m"],
        new_device=cheapest["resulting_state"]["new_device"],
    )
    assert replayed["verdict"] != "BLOCK"

    # Verdict stability matches endpoint
    st_local = compute_verdict_stability({"sim_changed": True, "vel_5m": 4, "new_device": True})
    client = TestClient(app)
    st_api = client.post("/api/robustness/stability", json={"sim_changed": True, "vel_5m": 4, "new_device": True}).json()
    assert st_local == st_api
    assert "Stability " in st_api["label"]
    assert st_api["total_count"] == 11
