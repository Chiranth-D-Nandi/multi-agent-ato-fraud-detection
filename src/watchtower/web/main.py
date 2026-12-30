"""FastAPI Control Room API & static server (Section 5.3)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import REPO_ROOT, load_settings
from watchtower.db import Database
from watchtower.egap import EGAPGate
from watchtower.lineage import LineageWriter
from watchtower.quota import QuotaLedger
from watchtower.tombstones import TombstoneStore

STATIC_DIR = REPO_ROOT / "static"
DIST_DIR = REPO_ROOT / "dist"
OUT_DIR = REPO_ROOT / "out"

app = FastAPI(title="ATO Watchtower", version="0.1.0")
_origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins or ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _load_replay() -> dict[str, Any]:
    replay_path = DIST_DIR / "data" / "replay.json"
    if not replay_path.exists():
        return {"scenarios": [], "signals": [], "patterns": [], "tombstones": []}
    return json.loads(replay_path.read_text(encoding="utf-8"))


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/styles.css")
def root_styles() -> FileResponse:
    return FileResponse(STATIC_DIR / "styles.css", media_type="text/css")


@app.get("/app.js")
def root_app_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript")


@app.get("/p14.js")
def root_p14_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "p14.js", media_type="application/javascript")


@app.get("/p15.js")
def root_p15_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "p15.js", media_type="application/javascript")


@app.get("/overdrive.js")
def root_overdrive_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "overdrive.js", media_type="application/javascript")


@app.api_route("/api/health", methods=["GET", "HEAD"])
def health() -> dict[str, Any]:
    from watchtower.web.llm_explain import health_llm_info
    from watchtower.web.model_router import resolve_provider_config

    settings = load_settings()
    rc = resolve_provider_config()
    hi = health_llm_info()
    return {
        "ok": True,
        "mode": settings.meko_mode,
        "llm_mode": "on" if rc["groq_configured"] else hi["llm_mode"],
        "llm_model": hi["llm_model"] or (rc["models"]["fast"] if rc["groq_configured"] else None),
        "llm_configured": bool(hi["llm_configured"] or rc["groq_configured"]),
        "llm_provider": rc["provider"],
        "llm_models": rc["models"],
        "groq_configured": rc["groq_configured"],
    }


@app.get("/api/llm/usage")
def get_llm_usage() -> dict[str, Any]:
    from watchtower.web.model_router import get_usage_summary

    return get_usage_summary()


@app.post("/api/explain/crossexam")
def post_explain_crossexam(request: Request, payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.model_router import (
        RateLimitExceededError,
        RouterConfigError,
        RouterUpstreamError,
        check_ip_rate_limit,
        cross_examine_decision,
    )

    client_ip = request.client.host if request.client else "global"
    verdict = str(payload.get("verdict") or "ALLOW").upper()
    evidence = payload.get("evidence")
    ev_list = [str(e) for e in evidence] if isinstance(evidence, list) else []
    ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
    decision_id = str(payload.get("decision_id") or ctx.get("id") or "latest")
    try:
        check_ip_rate_limit(client_ip)
        res = cross_examine_decision(decision_id=decision_id, verdict=verdict, evidence=ev_list, context=ctx)
        return JSONResponse(status_code=200, content=res)
    except RateLimitExceededError as exc:
        return JSONResponse(
            status_code=429,
            content={"error": str(exc), "retry_after": exc.retry_after_s},
            headers={"Retry-After": str(exc.retry_after_s)},
        )
    except (RouterConfigError, RouterUpstreamError) as exc:
        return JSONResponse(status_code=502, content={"error": str(exc), "verdict": verdict})


@app.get("/api/graph/case/{account}")
def get_case_graph(account: str) -> dict[str, Any]:
    from watchtower.web.case_graph import build_case_graph

    return build_case_graph(account)


@app.post("/api/whatif")
def post_whatif(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.whatif import run_whatif

    return run_whatif(
        account=str(payload.get("account") or "acct_whatif"),
        sim_changed=bool(payload.get("sim_changed", True)),
        new_device=bool(payload.get("new_device", True)),
        vel_5m=max(0, min(10, int(payload.get("vel_5m", 3)))),
        amount=float(payload.get("amount", 2500.0)),
        memory_active=bool(payload.get("memory_active", True)),
        patterns_on=bool(payload.get("patterns_enabled", True)),
    )


@app.post("/api/whatif/sweep")
def post_whatif_sweep(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.whatif import run_whatif_sweep

    body = payload or {}
    return run_whatif_sweep(
        sim_changed=bool(body.get("sim_changed", True)),
        new_device=bool(body.get("new_device", True)),
        vel_5m=max(0, min(10, int(body.get("vel_5m", 3)))),
        amount=float(body.get("amount", 2500.0)),
        memory_active=bool(body.get("memory_active", True)),
        patterns_on=bool(body.get("patterns_enabled", True)),
    )


@app.post("/api/benchmark/rerun")
def post_benchmark_rerun(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.science import run_ephemeral_benchmark_rerun

    body = payload or {}
    return run_ephemeral_benchmark_rerun(n_seeds=int(body.get("seeds", 5)))


@app.get("/api/memory/timeline/{account}")
def get_memory_timeline_api(account: str) -> dict[str, Any]:
    from watchtower.web.science import get_memory_timeline

    return get_memory_timeline(account)


@app.get("/api/adversarial/rbac")
def get_adversarial_rbac() -> dict[str, Any]:
    from watchtower.web.adversarial import build_rbac_matrix

    return build_rbac_matrix()


@app.post("/api/adversarial/inject")
def post_adversarial_inject(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.adversarial import evaluate_injection_claim
    from watchtower.web.model_router import RouterConfigError, RouterUpstreamError

    text = str(payload.get("text") or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="text is required")
    try:
        res = evaluate_injection_claim(text, account=str(payload.get("account") or "acct_adv_01"))
        return JSONResponse(status_code=200, content=res)
    except (RouterConfigError, RouterUpstreamError) as exc:
        return JSONResponse(status_code=502, content={"error": str(exc)})


@app.post("/api/transcribe")
async def post_transcribe(file: UploadFile = File(...)) -> JSONResponse:  # noqa: B008
    from watchtower.web.model_router import (
        RouterConfigError,
        RouterUpstreamError,
        transcribe_audio_groq,
    )

    data = await file.read()
    try:
        res = transcribe_audio_groq(
            filename=file.filename or "memo.webm",
            content=data,
            content_type=file.content_type or "audio/webm",
        )
        return JSONResponse(status_code=200, content=res)
    except (RouterConfigError, RouterUpstreamError) as exc:
        return JSONResponse(status_code=502, content={"error": str(exc)})
    except Exception as exc:
        return JSONResponse(status_code=502, content={"error": f"{type(exc).__name__}: {exc}"})


# Prompt 14 Phase 2-5 endpoints: Rings, Durable HITL, A2A v1.0, Ledger, Judge Summary
@app.get("/api/rings")
def get_rings_api() -> dict[str, Any]:
    from watchtower.web.domain_science import detect_rings, get_s10_ring_scenario
    from watchtower.web.live import get_live_engine

    snap = get_live_engine().snapshot()
    live_rings = detect_rings(snap.get("recent_events", []))
    s10 = get_s10_ring_scenario()
    return {
        "live": live_rings,
        "s10_scenario": {
            "id": s10["id"],
            "name": s10["name"],
            "verdict": s10["verdict"],
            "ring_detection": s10["ring_detection"],
        },
    }


@app.post("/api/langgraph/stepup")
def post_langgraph_stepup(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.durable_a2a import DurableHitlStore

    body = payload or {}
    account = str(body.get("account") or "acct_stepup_01")
    tid = body.get("thread_id")
    store = DurableHitlStore()
    return store.interrupt_stepup(account=account, thread_id=str(tid) if tid else None, state=body.get("state"))


@app.post("/api/langgraph/resume/{thread_id}")
def post_langgraph_resume(thread_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.durable_a2a import DurableHitlStore

    body = payload or {}
    decision = str(body.get("decision") or "approve")
    note = str(body.get("note") or "")
    store = DurableHitlStore()
    try:
        return store.resume(thread_id=thread_id, decision=decision, note=note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/.well-known/agent-card.json")
def get_a2a_agent_card() -> dict[str, Any]:
    from watchtower.web.durable_a2a import build_agent_card

    return build_agent_card()


@app.post("/a2a")
def post_a2a_rpc(request: Request, payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.durable_a2a import handle_a2a_jsonrpc

    expected_key = os.getenv("A2A_API_KEY", "").strip()
    if expected_key and request.headers.get("X-A2A-API-Key", "") != expected_key:
        return JSONResponse(status_code=401, content={"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32001, "message": "Invalid X-A2A-API-Key"}})
    return JSONResponse(status_code=200, content=handle_a2a_jsonrpc(payload))


@app.get("/api/ledger/verify")
def get_ledger_verify() -> dict[str, Any]:
    from watchtower.web.ledger_summary import DecisionLedger

    return DecisionLedger().verify()


@app.get("/api/judge-summary")
def get_judge_summary() -> JSONResponse:
    from watchtower.web.ledger_summary import build_judge_summary_markdown

    return JSONResponse(status_code=200, content={"markdown": build_judge_summary_markdown()})


# Prompt 15: Proof-Grade Rigor Endpoints (Shapley, Conformal, Biometrics, Capabilities, Merkle, Time-Travel, Evasion, Stability)
@app.post("/api/explain/shapley")
def post_explain_shapley(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.rigor_proof import compute_shapley, compute_shapley_for_decision

    decision_id = str(payload.get("decision_id") or "").strip()
    if decision_id:
        res = compute_shapley_for_decision(decision_id)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Decision '{decision_id}' not found")
        return JSONResponse(status_code=200, content=res)
    feats = payload.get("features")
    if isinstance(feats, dict):
        verdict = str(payload.get("verdict") or "ALLOW").upper()
        out = compute_shapley({str(k): float(v) for k, v in feats.items()}, verdict=verdict)
        return JSONResponse(status_code=200, content=out)
    raise HTTPException(status_code=400, detail="Provide decision_id or features dict")


@app.get("/api/conformal/report")
def get_conformal_report() -> dict[str, Any]:
    from watchtower.web.rigor_proof import public_conformal_report

    return public_conformal_report()


@app.post("/api/biometrics/enroll")
def post_biometrics_enroll(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.biometrics import BiometricsStore

    account = str(payload.get("account") or "").strip()
    samples = payload.get("samples")
    if not account:
        raise HTTPException(status_code=422, detail="account is required")
    try:
        res = BiometricsStore().enroll(account, samples if isinstance(samples, list) else [])
        return JSONResponse(status_code=200, content=res)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/biometrics/verify")
def post_biometrics_verify(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.biometrics import BiometricsStore

    account = str(payload.get("account") or "").strip()
    sample = payload.get("sample")
    if not account:
        raise HTTPException(status_code=422, detail="account is required")
    try:
        res = BiometricsStore().verify(account, sample)
        return JSONResponse(status_code=200, content=res)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/capabilities/mint")
def post_capabilities_mint(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.capabilities import mint_token, summarize_chain

    tok = mint_token(
        role=str(payload.get("role") or "billing_agent"),
        datapack=str(payload.get("datapack") or "signals"),
        access=str(payload.get("access") or "read"),
        account=str(payload["account"]) if payload.get("account") else None,
        ttl_s=int(payload.get("ttl_s", 3600)),
    )
    return {"token": tok, "capability_chain": summarize_chain(tok)}


@app.post("/api/capabilities/attenuate")
def post_capabilities_attenuate(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.capabilities import attenuate_token, summarize_chain

    tok = str(payload.get("token") or "")
    added = payload.get("caveats") if isinstance(payload.get("caveats"), dict) else {}
    if not tok:
        raise HTTPException(status_code=400, detail="token is required")
    att = attenuate_token(tok, added)
    return {"token": att, "capability_chain": summarize_chain(att)}


@app.post("/api/capabilities/verify")
def post_capabilities_verify(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.capabilities import verify_token

    tok = str(payload.get("token") or "")
    res = verify_token(
        tok,
        role=str(payload.get("role") or "billing_agent"),
        datapack=str(payload.get("datapack") or "patterns"),
        access=str(payload.get("access") or "write"),
        account=str(payload["account"]) if payload.get("account") else None,
    )
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


@app.get("/api/ledger/tree-head")
def get_ledger_tree_head() -> dict[str, Any]:
    from watchtower.web.ledger_summary import DecisionLedger

    return DecisionLedger().tree_head()


@app.post("/api/ledger/proof")
def post_ledger_proof(payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.ledger_summary import DecisionLedger

    idx = int(payload.get("index", 0))
    try:
        return JSONResponse(status_code=200, content=DecisionLedger().inclusion_proof(idx))
    except IndexError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/ledger/verify-proof")
def post_ledger_verify_proof(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.ledger_summary import verify_merkle_proof

    return verify_merkle_proof(payload)


@app.get("/api/ledger/consistency")
def get_ledger_consistency(
    from_size: int | None = Query(default=None, alias="from"),
    to_size: int | None = Query(default=None, alias="to"),
) -> dict[str, Any]:
    from watchtower.web.ledger_summary import DecisionLedger

    return DecisionLedger().consistency_pair(from_size=from_size, to_size=to_size)


@app.get("/api/langgraph/history/{thread_id}")
def get_langgraph_history(thread_id: str) -> dict[str, Any]:
    from watchtower.web.durable_a2a import DurableHitlStore

    history = DurableHitlStore().get_history(thread_id)
    if not history:
        raise HTTPException(status_code=404, detail=f"No checkpoints found for thread '{thread_id}'")
    return {"thread_id": thread_id, "count": len(history), "checkpoints": history}


@app.post("/api/langgraph/fork/{thread_id}")
def post_langgraph_fork(thread_id: str, payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.durable_a2a import DurableHitlStore

    cp_id = str(payload.get("checkpoint_id") or "")
    patch = payload.get("patch") if isinstance(payload.get("patch"), dict) else {}
    if not cp_id:
        raise HTTPException(status_code=400, detail="checkpoint_id is required")
    try:
        res = DurableHitlStore().fork_thread(thread_id=thread_id, checkpoint_id=cp_id, patch=patch)
        return JSONResponse(status_code=200, content=res)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/robustness/evasion")
def post_robustness_evasion(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.robustness_p15 import find_evasion_frontier

    body = payload or {}
    feats = body.get("features") if isinstance(body.get("features"), dict) else body
    return find_evasion_frontier(feats)


@app.post("/api/robustness/stability")
def post_robustness_stability(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.robustness_p15 import compute_verdict_stability

    body = payload or {}
    feats = body.get("features") if isinstance(body.get("features"), dict) else body
    return compute_verdict_stability(feats)


# ContextCon Grand-Prize Overdrive Endpoints (B1-B9 & Phase C)
@app.get("/api/overdrive/scenarios")
def get_overdrive_scenarios() -> dict[str, Any]:
    from watchtower.web.overdrive import run_overdrive_scenarios

    items = run_overdrive_scenarios()
    return {"count": len(items), "all_passed": all(i["passed"] for i in items), "scenarios": items}


@app.post("/api/overdrive/scan-fields")
def post_overdrive_scan_fields(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.overdrive import scan_event_free_text_fields

    return scan_event_free_text_fields(payload, use_llm_guard=bool(payload.get("use_llm_guard", False)))


@app.post("/api/decisions/{decision_id}/sar")
def post_decision_sar(decision_id: str, payload: dict[str, Any] | None = None) -> JSONResponse:
    from watchtower.web.agent_lab import find_decision_record
    from watchtower.web.model_router import RouterConfigError, RouterUpstreamError
    from watchtower.web.overdrive import generate_sar_dossier

    body = payload or {}
    bundle = find_decision_record(decision_id) or body.get("bundle") or body
    if not isinstance(bundle, dict) or not bundle:
        bundle = {"decision_id": decision_id, "verdict": "BLOCK", "amount": 0.0, "evidence_event_ids": []}
    try:
        res = generate_sar_dossier(decision_id, bundle)
        return JSONResponse(status_code=200, content=res)
    except (RouterConfigError, RouterUpstreamError) as exc:
        return JSONResponse(status_code=502, content={"error": str(exc), "decision_id": decision_id})


@app.get("/api/shadow/candidates")
def get_shadow_candidates() -> dict[str, Any]:
    from watchtower.web.overdrive import ShadowPromotionStore

    items = ShadowPromotionStore().list_all()
    return {"count": len(items), "candidates": items}


@app.post("/api/shadow/candidates")
def post_shadow_register(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.overdrive import ShadowPromotionStore

    cid = str(payload.get("candidate_id") or "").strip()
    name = str(payload.get("name") or cid).strip()
    sig = str(payload.get("signal") or "").strip() or None
    if not cid:
        raise HTTPException(status_code=422, detail="candidate_id is required")
    return ShadowPromotionStore().register(cid, name, signal=sig)


@app.post("/api/shadow/candidates/{candidate_id}/eval")
def post_shadow_eval(candidate_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.overdrive import ShadowPromotionStore

    try:
        return ShadowPromotionStore().record_eval(
            candidate_id,
            predicted_fraud=bool(payload.get("predicted_fraud", True)),
            actual_fraud=bool(payload.get("actual_fraud", True)),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/shadow/candidates/{candidate_id}/promote")
def post_shadow_promote(candidate_id: str) -> JSONResponse:
    from watchtower.web.overdrive import ShadowPromotionError, ShadowPromotionStore

    try:
        res = ShadowPromotionStore().promote(candidate_id)
        return JSONResponse(status_code=200, content=res)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ShadowPromotionError as exc:
        return JSONResponse(status_code=409, content={"error": str(exc), "counters": exc.counters})


@app.get("/api/benchmark/time-to-detect")
def get_time_to_detect() -> dict[str, Any]:
    from watchtower.web.overdrive import compute_time_to_detect

    return compute_time_to_detect()


@app.post("/api/decisions/{decision_id}/expected-loss")
def post_decision_expected_loss(decision_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.overdrive import compute_expected_loss

    body = payload or {}
    return compute_expected_loss(
        decision_id=decision_id,
        amount=float(body.get("amount", 2500.0)),
        score=float(body.get("score", 0.9)),
    )


@app.get("/api/benchmark/evalue")
def get_benchmark_evalue(
    full_hits: int | None = Query(default=None, ge=0),
    baseline_hits: int | None = Query(default=None, ge=0),
    n_trials: int | None = Query(default=None, ge=1),
) -> dict[str, Any]:
    from watchtower.web.overdrive import compute_sequential_evalue

    p = OUT_DIR / "benchmark_100x" / "three_way.json"
    summary: dict[str, Any] = {}
    n_default = 30
    if p.exists():
        art = json.loads(p.read_text(encoding="utf-8"))
        summary = art.get("summary") or {}
        n_default = int(art.get("n_runs_per_arm") or art.get("seeds") or 30)
    n_val = n_trials if n_trials is not None else n_default
    full_det = float((summary.get("full") or {}).get("detection_mean", 1.0))
    base_det = float((summary.get("stateless") or {}).get("detection_mean", 0.8208))
    f_val = full_hits if full_hits is not None else round(full_det * n_val)
    b_val = baseline_hits if baseline_hits is not None else round(base_det * n_val)
    res = compute_sequential_evalue(full_hits=f_val, baseline_hits=b_val, n_trials=n_val)
    res["derived_from_artifact"] = full_hits is None and baseline_hits is None and n_trials is None
    res["full_hits"] = f_val
    res["baseline_hits"] = b_val
    return res


@app.get("/api/health/deep")
def get_deep_health() -> dict[str, Any]:
    from watchtower.web.ledger_summary import deep_health_pings

    return {"ok": True, "dependencies": deep_health_pings()}


@app.post("/api/explain")
def post_explain(request: Request, payload: dict[str, Any]) -> JSONResponse:
    from watchtower.web.llm_explain import LLMProviderError, LLMUnavailableError, explain_with_llm
    from watchtower.web.model_router import (
        RateLimitExceededError,
        RouterConfigError,
        RouterUpstreamError,
        cached_explain,
        check_ip_rate_limit,
        resolve_provider_config,
    )

    client_ip = request.client.host if request.client else "global"
    verdict = str(payload.get("verdict") or "ALLOW").upper()
    evidence = payload.get("evidence")
    ev_list = [str(e) for e in evidence] if isinstance(evidence, list) else []
    ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
    decision_id = str(payload.get("decision_id") or ctx.get("id") or "verdict_live")
    question = str(payload.get("question") or "Explain why this deterministic verdict fired in 2 concise sentences.")
    try:
        from watchtower.web.rigor_proof import compute_shapley_for_decision

        shap_res = compute_shapley_for_decision(decision_id) if decision_id and decision_id != "verdict_live" else None
        if shap_res is not None and shap_res.get("attributions"):
            top2 = [f"{a['label']} ({a['phi']:+.2f})" for a in shap_res["attributions"][:2]]
            ctx = {**ctx, "top_shapley_features": top2}
            ev_list = [*ev_list, f"Top Shapley drivers: {', '.join(top2)}"]
    except Exception:
        pass
    try:
        check_ip_rate_limit(client_ip)
        rc = resolve_provider_config()
        if rc["groq_configured"]:
            res = cached_explain(decision_id=decision_id, verdict=verdict, evidence=ev_list, context=ctx)
            return JSONResponse(status_code=200, content=res)
        res = explain_with_llm(verdict=verdict, evidence=ev_list, context=ctx, question=question)
        return JSONResponse(status_code=200, content=res)
    except RateLimitExceededError as exc:
        return JSONResponse(
            status_code=429,
            content={"error": str(exc), "retry_after": exc.retry_after_s},
            headers={"Retry-After": str(exc.retry_after_s)},
        )
    except (LLMUnavailableError, LLMProviderError, RouterConfigError, RouterUpstreamError) as exc:
        return JSONResponse(status_code=502, content={"error": str(exc), "verdict": verdict})


@app.get("/api/scenarios")
def list_scenarios() -> list[dict[str, Any]]:
    replay = _load_replay()
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "passed": s["passed"],
            "assertions": s["assertions"],
            "metrics": s.get("metrics", {}),
            "card_count": len(s.get("cards", [])),
        }
        for s in replay.get("scenarios", [])
    ]


@app.get("/api/scenarios/{scenario_id}")
def get_scenario(scenario_id: str) -> dict[str, Any]:
    sid = scenario_id.upper()
    replay = _load_replay()
    for s in replay.get("scenarios", []):
        if s["id"].upper() == sid:
            return s
    raise HTTPException(status_code=404, detail=f"Scenario {scenario_id} not found")


@app.get("/api/traces")
def list_traces(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    replay = _load_replay()
    cards: list[dict[str, Any]] = []
    for s in replay.get("scenarios", []):
        for c in s.get("cards", []):
            cards.append({**c, "scenario_id": s["id"]})
    cards.sort(key=lambda c: c.get("ts", ""), reverse=True)
    return cards[:limit]


@app.get("/api/traces/{decision_id}")
def get_trace(decision_id: str) -> dict[str, Any]:
    replay = _load_replay()
    for s in replay.get("scenarios", []):
        for c in s.get("cards", []):
            if c.get("decision_id") == decision_id:
                return {**c, "scenario_id": s["id"]}
    raise HTTPException(status_code=404, detail=f"Trace {decision_id} not found")


@app.get("/api/memories")
def list_memories(dp: str = Query(default="signals")) -> list[dict[str, Any]]:
    replay = _load_replay()
    if dp == "patterns":
        return replay.get("patterns", [])
    if dp == "signals":
        return replay.get("signals", [])
    raise HTTPException(status_code=400, detail="dp must be 'signals' or 'patterns'")


@app.get("/api/tombstones")
def list_tombstones(open: bool = Query(default=True)) -> list[dict[str, Any]]:  # noqa: A002
    replay = _load_replay()
    items = replay.get("tombstones", [])
    if open:
        return [t for t in items if not t.get("restored_at")]
    return items


@app.post("/api/tombstones/{tombstone_id}/restore")
def restore_tombstone(tombstone_id: str) -> dict[str, Any]:
    s3_db = REPO_ROOT / "data" / "scenarios" / "s3" / "s3.db"
    if s3_db.exists():
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": s3_db}))
        lineage = LineageWriter(db)
        ts_store = TombstoneStore(db, lineage=lineage)
        tmb = ts_store.get(tombstone_id)
        if tmb is not None:
            gate = EGAPGate(db=db, lineage=lineage, tombstones=ts_store)
            adapter = LocalMekoAdapter(REPO_ROOT / "data" / "scenarios" / "s3" / "restore_local")
            dp = adapter.datapack_create("signals")
            c = tmb["content"]
            res = gate.gate_add_signal(
                adapter,
                kind=c.get("kind", "SUPPORT_RISK"),
                text=c.get("text", ""),
                event_ids=c.get("event_ids", []),
                ts=c.get("ts", "2026-11-07T00:00:00Z"),
                agent=c.get("agent", "support_agent"),
                trace_id=f"trc_restore_{tombstone_id}",
                datapack_id=dp,
            )
            if res.allowed and res.memory_id:
                ts_store.mark_restored(tombstone_id, res.memory_id, trace_id=f"trc_restore_{tombstone_id}")
            adapter.close()
            db.close()
            return {
                "tombstone_id": tombstone_id,
                "restored": res.allowed,
                "reason": res.reason,
                "memory_id": res.memory_id,
            }
        db.close()
    return {
        "tombstone_id": tombstone_id,
        "restored": False,
        "reason": "NOT_FOUND_OR_REPLAY_ONLY",
        "memory_id": None,
    }


@app.get("/api/quota")
def get_quota() -> dict[str, Any]:
    settings = load_settings()
    ledger = QuotaLedger(settings.quota_ledger_path, mode=settings.meko_mode)
    return ledger.summarize()


@app.get("/api/benchmark/summary.json")
def get_benchmark_summary() -> JSONResponse:
    summary_path = OUT_DIR / "summary.json"
    if not summary_path.exists():
        summary_path = DIST_DIR / "data" / "benchmark" / "summary.json"
    if not summary_path.exists():
        raise HTTPException(status_code=404, detail="Benchmark summary not generated yet")
    return JSONResponse(json.loads(summary_path.read_text(encoding="utf-8")))


@app.get("/api/sessions/summary.json")
def get_sessions_summary() -> JSONResponse:
    p = OUT_DIR / "sessions" / "summary_sessions.json"
    if not p.exists():
        p = DIST_DIR / "data" / "benchmark" / "sessions_summary.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Sessions summary not generated yet")
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")))


@app.get("/api/learning")
def list_learning_events(limit: int = Query(default=200, ge=1, le=1000)) -> list[dict[str, Any]]:
    p = OUT_DIR / "sessions" / "learning_events.jsonl"
    if not p.exists():
        return []
    rows = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    return rows[:limit]


def _resolve_case_db() -> Path | None:
    """Return the newest available SQLite case DB (avoids hardcoding s1.db)."""
    scenarios_dir = REPO_ROOT / "data" / "scenarios"
    if scenarios_dir.exists():
        dbs = sorted(scenarios_dir.rglob("*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        if dbs:
            return dbs[0]
    fallback = REPO_ROOT / "data" / "watchtower.db"
    return fallback if fallback.exists() else None


@app.post("/api/feedback")
def submit_feedback(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.feedback import FeedbackError, FeedbackStore

    db_path = _resolve_case_db()
    if db_path is None:
        raise HTTPException(status_code=404, detail="No active case DB found")
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": db_path}))
    lineage = LineageWriter(db)
    fb = FeedbackStore(db, lineage)
    try:
        row = fb.ingest_one(
            payload,
            seed=int(payload.get("seed", 7)),
            session_k=payload.get("session_k"),
            source="analyst",
            actor=str(payload.get("actor", "analyst_ui")),
            trace_id="trc_api_feedback",
        )
        return {"ok": True, "feedback_id": row.feedback_id, "outcome": row.outcome, "db": db_path.name}
    except FeedbackError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        db.close()


def _build_learning_mgr(db_path: Path):
    from watchtower.bpv import BPVManager
    from watchtower.feedback import FeedbackStore
    from watchtower.learning import LearningManager
    from watchtower.revocation import RevocationManager

    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": db_path}))
    lineage = LineageWriter(db)
    ts_store = TombstoneStore(db, lineage=lineage)
    rev = RevocationManager(db=db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=ts_store)
    fb = FeedbackStore(db, lineage)
    lm = LearningManager(db=db, lineage=lineage, tombstones=ts_store, bpv=bpv, revocation=rev, feedback=fb)
    return db, lineage, fb, bpv, lm


@app.get("/api/learning/live")
def learning_live() -> dict[str, Any]:
    """F1: Return live feedback, candidates, patterns, and recent lineage from active case DB."""
    db_path = _resolve_case_db()
    if db_path is None:
        return {"db": None, "feedback": [], "candidates": [], "patterns": [], "lineage": []}
    db, lineage, fb, bpv, lm = _build_learning_mgr(db_path)
    try:
        with db.connect() as conn:
            fb_rows = [dict(r) for r in conn.execute("SELECT * FROM feedback ORDER BY created_at DESC LIMIT 50").fetchall()]
            lin_rows = [dict(r) for r in conn.execute("SELECT * FROM lineage ORDER BY rowid DESC LIMIT 50").fetchall()]
        return {
            "db": db_path.name,
            "feedback": fb_rows,
            "candidates": [c.__dict__ for c in lm.list()],
            "patterns": bpv.list_all(),
            "lineage": lin_rows,
        }
    finally:
        db.close()


@app.post("/api/learning/propose")
def propose_candidate(payload: dict[str, Any]) -> dict[str, Any]:
    """F1: Propose a learning candidate from confirmed feedback (runs real gate checks)."""
    db_path = _resolve_case_db()
    if db_path is None:
        raise HTTPException(status_code=404, detail="No active case DB found")
    db, _lineage, fb, _bpv, lm = _build_learning_mgr(db_path)
    try:
        feedback_ids = list(payload.get("feedback_ids") or [])
        if not feedback_ids and payload.get("feedback_id"):
            feedback_ids = [str(payload["feedback_id"])]
        if not feedback_ids:
            raise HTTPException(status_code=400, detail="feedback_ids is required")

        ev_ids: list[str] = list(payload.get("evidence_event_ids") or [])
        if not ev_ids:
            for fid in feedback_ids:
                row = fb.get(fid)
                if row and row.get("event_id") and row["event_id"] not in ev_ids:
                    ev_ids.append(str(row["event_id"]))
        text = str(payload.get("text") or "").strip()
        if not text:
            cites = " ".join(f"[evt:{e}]" for e in ev_ids[:5])
            text = f"Confirmed analyst feedback pattern citing {cites}".strip()
        elif ev_ids and all(f"[evt:{e}]" not in text for e in ev_ids):
            text = f"{text} " + " ".join(f"[evt:{e}]" for e in ev_ids[:5])

        cand = lm.propose(
            seed=int(payload.get("seed", 7)),
            proposed_by=str(payload.get("proposed_by", "analyst_ui")),
            kind=str(payload.get("kind", "NEW_PATTERN")),
            text=text,
            evidence_event_ids=ev_ids,
            feedback_ids=feedback_ids,
            session_k=payload.get("session_k"),
            trace_id=f"trc_propose_{feedback_ids[0]}",
        )
        gate_res = lm.gate(cand)
        return {
            "ok": True,
            "candidate_id": cand.candidate_id,
            "status": cand.status,
            "gate_preview_allowed": gate_res.allowed,
            "gate_preview_reason": gate_res.reason,
            "evidence_event_ids": cand.evidence_event_ids,
            "feedback_ids": cand.feedback_ids,
            "text": cand.text,
            "db": db_path.name,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        db.close()


@app.post("/api/learning/candidates/{candidate_id}/approve")
def approve_candidate(candidate_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """F1: Run real learning gate + BPV promotion on a candidate (never bypasses rejections)."""
    db_path = _resolve_case_db()
    if db_path is None:
        raise HTTPException(status_code=404, detail="No active case DB found")
    body = payload or {}
    db, _lineage, _fb, _bpv, lm = _build_learning_mgr(db_path)
    adapter = LocalMekoAdapter(db_path.parent / "learning_local")
    try:
        cand = lm.get(candidate_id)
        if cand is None:
            raise HTTPException(status_code=404, detail=f"Candidate {candidate_id} not found")
        dp = adapter.datapack_create("patterns")
        pat_id = lm.approve(
            adapter,
            cand,
            datapack_id=dp,
            seed=int(body.get("seed", 7)),
            trace_id=str(body.get("trace_id", f"trc_approve_{candidate_id}")),
            decider=str(body.get("decider", "gate")),
        )
        updated = lm.get(candidate_id)
        return {
            "ok": True,
            "candidate_id": candidate_id,
            "pattern_id": pat_id,
            "status": updated.status if updated else "approved",
            "db": db_path.name,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        adapter.close()
        db.close()


@app.get("/api/cases/{account_id}")
def get_case_timeline(account_id: str) -> dict[str, Any]:
    """F4: Stitch events, decisions, feedback, matched patterns, and lineage for one account."""
    replay = _load_replay()
    nodes: list[dict[str, Any]] = []
    agents_seen: set[str] = set()
    evidence_count = 0
    terminal_action = "ALLOW"
    first_signal = ""
    last_ts = ""

    # Pull matching scenario cards & events from replay.json
    for s in replay.get("scenarios", []):
        for ev in s.get("events", []):
            if ev.get("account_id") == account_id:
                nodes.append({
                    "ts": ev.get("ts", ""),
                    "type": "event",
                    "label": ev.get("event_type", "event"),
                    "why": ev.get("payload_text", ""),
                    "ref_id": ev.get("event_id", ""),
                    "channel": ev.get("channel", ""),
                    "scenario_id": s["id"],
                })
        for c in s.get("cards", []):
            ev_ids = list(c.get("evidence_event_ids") or c.get("evidence") or [])
            if c.get("account_id") == account_id or any(account_id in str(x) for x in c.get("claims", [])):
                action = str(c.get("action", "ALLOW"))
                terminal_action = action
                last_ts = str(c.get("ts", last_ts))
                agents_seen.update(c.get("agents") or c.get("channels") or [])
                evidence_count += len(ev_ids)
                nodes.append({
                    "ts": c.get("ts", ""),
                    "type": "decision",
                    "label": action,
                    "why": c.get("summary") or (c.get("claims")[0] if c.get("claims") else ""),
                    "ref_id": c.get("decision_id", ""),
                    "scenario_id": s["id"],
                    "evidence_count": len(ev_ids),
                    "ring_ids": c.get("ring_ids", []),
                })

    # Enrich from active SQLite case DB (events, feedback, patterns, lineage)
    db_path = _resolve_case_db()
    if db_path is not None:
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": db_path}))
        try:
            with db.connect() as conn:
                ev_rows = conn.execute(
                    "SELECT event_id, ts, channel, event_type, payload_text FROM events WHERE account_id = ? ORDER BY ts ASC",
                    (account_id,),
                ).fetchall()
                existing_refs = {n["ref_id"] for n in nodes}
                for r in ev_rows:
                    if r["event_id"] not in existing_refs:
                        nodes.append({
                            "ts": r["ts"],
                            "type": "event",
                            "label": r["event_type"],
                            "why": r["payload_text"],
                            "ref_id": r["event_id"],
                            "channel": r["channel"],
                        })
                        if r["channel"]:
                            agents_seen.add(f"{r['channel']}_agent")
                fb_rows = conn.execute(
                    "SELECT feedback_id, ts, outcome, strength, actor, notes FROM feedback WHERE account_id = ? ORDER BY ts ASC",
                    (account_id,),
                ).fetchall()
                for r in fb_rows:
                    nodes.append({
                        "ts": r["ts"],
                        "type": "feedback",
                        "label": f"{r['outcome']} ({r['strength']})",
                        "why": f"actor={r['actor']} {r['notes'] or ''}".strip(),
                        "ref_id": r["feedback_id"],
                    })
                pat_rows = conn.execute(
                    "SELECT pattern_id, valid_from, text FROM patterns WHERE text LIKE ? ORDER BY valid_from ASC",
                    (f"%{account_id}%",),
                ).fetchall()
                for r in pat_rows:
                    nodes.append({
                        "ts": r["valid_from"],
                        "type": "pattern",
                        "label": f"pattern {r['pattern_id']}",
                        "why": str(r["text"])[:160],
                        "ref_id": r["pattern_id"],
                    })
                lin_rows = conn.execute(
                    "SELECT ts, action, outcome, actor, ref_id, detail FROM lineage WHERE detail LIKE ? ORDER BY ts ASC LIMIT 30",
                    (f"%{account_id}%",),
                ).fetchall()
                for r in lin_rows:
                    nodes.append({
                        "ts": r["ts"],
                        "type": "lineage",
                        "label": f"{r['action']} ({r['outcome']})",
                        "why": f"actor={r['actor']}",
                        "ref_id": r["ref_id"] or "",
                    })
        finally:
            db.close()

    nodes.sort(key=lambda n: str(n.get("ts", "")))
    if not nodes:
        raise HTTPException(status_code=404, detail=f"No timeline records found for account {account_id}")

    ev_nodes = [n for n in nodes if n["type"] == "event"]
    if ev_nodes:
        first_signal = f"{ev_nodes[0]['label']} {str(ev_nodes[0]['ts'])[11:16]}"
    if not last_ts:
        last_ts = str(nodes[-1].get("ts", ""))
    chain_parts = [n["label"] for n in nodes[:4]]
    summary = (
        f"first signal: {first_signal or (chain_parts[0] if chain_parts else 'n/a')} -> "
        f"{terminal_action} {last_ts[11:16]}, {max(1, len(agents_seen))} agent(s), "
        f"{max(evidence_count, len(ev_nodes))} evidence piece(s) (rule-generated, LLM_MODE=off)"
    )
    return {
        "account_id": account_id,
        "summary": summary,
        "node_count": len(nodes),
        "terminal_action": terminal_action,
        "agents": sorted(agents_seen),
        "nodes": nodes,
    }


@app.get("/api/100x/benchmark")
def get_100x_benchmark() -> JSONResponse:
    p = OUT_DIR / "benchmark_100x" / "three_way.json"
    if not p.exists():
        p = DIST_DIR / "data" / "benchmark" / "three_way_100x.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="100x benchmark not generated yet")
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")))


@app.get("/api/100x/sandbox")
def get_100x_sandbox(case_id: str = Query(default="sandbox_001")) -> dict[str, Any]:
    from watchtower.core100x.domain_eval import run_sandbox_case

    res = run_sandbox_case(case_id=case_id)
    return {
        "case_id": res.case_id,
        "verdict": res.verdict,
        "flow_edges": res.flow_edges,
        "health": res.health,
    }


@app.api_route("/api/100x/health", methods=["GET", "HEAD"])
def get_100x_health() -> dict[str, Any]:
    from watchtower.core100x.domain_eval import health_probe

    return health_probe()


@app.post("/api/100x/inject/{mode}")
def post_100x_inject(mode: str) -> dict[str, Any]:
    from watchtower.core100x.domain_eval import inject_failure_mode

    try:
        return inject_failure_mode(mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _build_federation():
    from watchtower.core100x.contracts import ContextItem, ContextPack
    from watchtower.core100x.federation import FederatedClient, MultiClientFederation

    fed = MultiClientFederation()
    fed.register(FederatedClient("claude_code", "langgraph", "login_agent", {"sql", "memory"}))
    fed.register(FederatedClient("cursor", "autogen", "device_agent", {"memory", "trace"}))
    fed.register(
        FederatedClient(
            "watchtower_custom",
            "crewai",
            "lead_investigator",
            {"sql", "memory", "trace"},
        )
    )
    pack = ContextPack(
        caseId="fed_case_001",
        role="login_agent",
        items=[
            ContextItem("sql", "velocity_5m:acct_0001", 1.0, "postgres"),
            ContextItem("memory", "pat_7_smoke", 0.91, "meko"),
            ContextItem("trace", "dec_C_7_00220", 0.88, "dag"),
        ],
        rotScore=0.08,
    )
    fed.a2a_handshake("claude_code", "cursor", pack)
    fed.a2a_handshake("cursor", "watchtower_custom", pack)
    fed.write_shared_fact("claude_code", "acct_0001", "high_risk_sim_swap")
    return fed, pack


_FEDERATION_STATE: tuple[Any, Any] | None = None


def _get_federation():
    global _FEDERATION_STATE
    if _FEDERATION_STATE is None:
        _FEDERATION_STATE = _build_federation()
    return _FEDERATION_STATE


def _serialize_federation(fed) -> dict[str, Any]:
    return {
        "clients": [
            {
                "client_id": c.client_id,
                "framework": c.framework,
                "role": c.role,
                "capabilities": sorted(c.capabilities),
                "latency_ms": c.latency_ms,
                "error_rate": c.error_rate,
                "active": c.active,
            }
            for c in fed.clients.values()
        ],
        "frameworks": sorted({c.framework for c in fed.clients.values()}),
        "handshakes": list(fed.handshakes),
        "conflicts": list(fed.conflict_queue),
        "shared_facts": dict(fed.shared_facts),
        "session_log": list(fed.session_log),
    }


@app.get("/api/100x/federation")
def get_100x_federation() -> dict[str, Any]:
    fed, _ = _get_federation()
    return _serialize_federation(fed)


@app.post("/api/100x/federation/handshake")
def post_100x_federation_handshake(payload: dict[str, Any]) -> dict[str, Any]:
    fed, pack = _get_federation()
    sender = str(payload.get("sender") or "claude_code")
    receiver = str(payload.get("receiver") or "watchtower_custom")
    if sender not in fed.clients or receiver not in fed.clients:
        raise HTTPException(status_code=400, detail="Unknown federated client")
    hs = fed.a2a_handshake(sender, receiver, pack)
    return {"handshake": hs, "state": _serialize_federation(fed)}


@app.post("/api/100x/federation/conflict")
def post_100x_federation_conflict(payload: dict[str, Any]) -> dict[str, Any]:
    fed, _ = _get_federation()
    client_id = str(payload.get("client_id") or "cursor")
    key = str(payload.get("key") or "acct_0001")
    value = str(payload.get("value") or "benign_override_attempt")
    status = fed.write_shared_fact(client_id, key, value)
    return {"status": status, "state": _serialize_federation(fed)}


@app.post("/api/100x/federation/swap")
def post_100x_federation_swap(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.core100x.federation import FederatedClient

    fed, _ = _get_federation()
    old_id = str(payload.get("old_id") or "cursor")
    new_id = str(payload.get("new_id") or "cursor_v2")
    new_client = FederatedClient(
        new_id,
        str(payload.get("framework") or "autogen"),
        str(payload.get("role") or "device_agent"),
        {"memory", "trace"},
    )
    fed.swap_client(old_id, new_client)
    return {"swapped": old_id, "new_client": new_id, "state": _serialize_federation(fed)}


@app.get("/api/100x/federation/export")
def get_100x_federation_export() -> JSONResponse:
    fed, _ = _get_federation()
    return JSONResponse(json.loads(fed.export_audit_json()))


@app.post("/api/100x/fork")
def post_100x_fork(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.core100x.contracts import DecisionNode
    from watchtower.core100x.domain_eval import detect_sim_swap_ato
    from watchtower.core100x.tracing_rot import CausalDAG

    decision_id = str(payload.get("decision_id") or "dec_fork_01")
    orig_sim = bool(payload.get("orig_sim_changed", True))
    orig_vel = int(payload.get("orig_vel_5m", 5))
    orig_dev = bool(payload.get("orig_new_device", True))
    fork_sim = bool(payload.get("sim_changed", False))
    fork_vel = int(payload.get("vel_5m", 2))
    fork_dev = bool(payload.get("new_device", True))

    orig_res = detect_sim_swap_ato(sim_changed=orig_sim, vel_5m=orig_vel, new_device=orig_dev)
    fork_res = detect_sim_swap_ato(sim_changed=fork_sim, vel_5m=fork_vel, new_device=fork_dev)

    dag = CausalDAG(decision_id)
    dag.add_node(DecisionNode(f"{decision_id}_n1", "sql", "transaction_agent", [], 2.4, 0))
    dag.add_node(DecisionNode(f"{decision_id}_n2", "retrieval", "lead_investigator", [f"{decision_id}_n1"], 4.2, 0))
    fork_diff = dag.fork_and_rerun(f"{decision_id}_n2", override_latency_ms=2.8, override_tokens=0)

    return {
        "decision_id": decision_id,
        "original": {
            "verdict": payload.get("original_verdict") or orig_res["verdict"],
            "score": orig_res["score"],
            "evidence": orig_res["evidence"],
        },
        "forked": {
            "verdict": fork_res["verdict"],
            "score": fork_res["score"],
            "evidence": fork_res["evidence"],
        },
        "changed": (payload.get("original_verdict") or orig_res["verdict"]) != fork_res["verdict"],
        "dag_fork": fork_diff,
    }


@app.get("/api/agents")
def get_agents() -> list[dict[str, Any]]:
    from watchtower.web.live import get_live_engine

    return get_live_engine().agent_registry()


@app.post("/api/agents/{code_name}/test")
def post_agent_test(code_name: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.agent_lab import REAL_AGENT_CLASSES, run_agent_test

    if code_name not in REAL_AGENT_CLASSES:
        raise HTTPException(status_code=404, detail=f"Unknown agent: {code_name}")
    body = payload or {}
    scenario_id = str(body.get("scenario_id") or "S1")
    custom_event = body.get("event") if isinstance(body.get("event"), dict) else None
    return run_agent_test(code_name, scenario_id=scenario_id, custom_event=custom_event)


@app.get("/api/100x/federation/executions")
def get_100x_federation_executions() -> dict[str, Any]:
    from watchtower.web.frameworks import list_executions

    return list_executions()


@app.post("/api/100x/federation/run/langgraph")
def post_100x_federation_run_langgraph(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.frameworks import run_langgraph_adjudication
    from watchtower.web.live import get_live_engine

    body = payload or {}
    account = str(body.get("account") or "acct_0001")
    sim_changed = bool(body.get("sim_changed", True))
    vel_5m = int(body.get("vel_5m", 3))
    new_device = bool(body.get("new_device", True))
    eng = get_live_engine()
    return run_langgraph_adjudication(
        account=account,
        sim_changed=sim_changed,
        vel_5m=vel_5m,
        new_device=new_device,
        sql_ctx=eng.sql,
        use_mcp_session=True,
    )


@app.post("/api/100x/federation/run/autogen")
def post_100x_federation_run_autogen(payload: dict[str, Any] | None = None) -> JSONResponse:
    from watchtower.web.frameworks import run_autogen_session

    body = payload or {}
    code, result = run_autogen_session(
        case_id=str(body.get("case_id") or "fed_case_001"),
        account=str(body.get("account") or "acct_0001"),
    )
    return JSONResponse(status_code=code, content=result)


@app.post("/api/100x/federation/run/crewai")
def post_100x_federation_run_crewai(payload: dict[str, Any] | None = None) -> JSONResponse:
    from watchtower.web.frameworks import run_crewai_investigation

    body = payload or {}
    code, result = run_crewai_investigation(
        decision_id=str(body.get("decision_id") or "latest"),
        account=str(body.get("account") or "acct_0001"),
    )
    return JSONResponse(status_code=code, content=result)


@app.post("/api/100x/demo/run")
def post_100x_demo_run() -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    return get_live_engine().run_60s_demo()


@app.post("/api/live/memory/clear")
def post_live_memory_clear(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    body = payload or {}
    account = str(body.get("account") or "").strip()
    if not account:
        raise HTTPException(status_code=400, detail="account is required")
    return get_live_engine().clear_account_memory(account)


@app.post("/api/live/memory/restore")
def post_live_memory_restore(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    body = payload or {}
    account = str(body.get("account") or "").strip()
    if not account:
        raise HTTPException(status_code=400, detail="account is required")
    return get_live_engine().restore_account_memory(account)


@app.get("/api/live/state")
def get_live_state() -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    return get_live_engine().snapshot()


@app.post("/api/live/event")
def post_live_event(payload: dict[str, Any]) -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    return get_live_engine().process_event(payload)


@app.post("/api/live/attack/{kind}")
def post_live_attack(kind: str) -> dict[str, Any]:
    from watchtower.web.live import get_live_engine

    try:
        return get_live_engine().trigger_attack(kind)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/live/stream")
async def stream_live_events() -> StreamingResponse:
    from watchtower.web.live import get_live_engine

    engine = get_live_engine()
    queue = engine.subscribe()

    async def event_gen():
        try:
            snap = engine.snapshot()
            yield f"data: {json.dumps({'type': 'snapshot', 'backend': snap['backend'], 'neon_connected': snap['neon_connected'], 'stopped_amount_usd': snap['stopped_amount_usd'], 'total_events': snap['total_events']})}\n\n"
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                    if ev.get("type") == "agent_step":
                        yield f"data: {json.dumps(ev)}\n\n"
                    else:
                        yield f"data: {json.dumps({'type': 'decision', 'event': ev})}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            engine.unsubscribe(queue)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


# Keep static assets mounted cleanly without shadowing /api routes
if (STATIC_DIR).exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if (DIST_DIR / "data").exists():
    app.mount("/data", StaticFiles(directory=str(DIST_DIR / "data")), name="data")
