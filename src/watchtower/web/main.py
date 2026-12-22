"""FastAPI Control Room API & static server (Section 5.3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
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


def _load_replay() -> dict[str, Any]:
    replay_path = DIST_DIR / "data" / "replay.json"
    if not replay_path.exists():
        return {"scenarios": [], "signals": [], "patterns": [], "tombstones": []}
    return json.loads(replay_path.read_text(encoding="utf-8"))


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    settings = load_settings()
    return {"ok": True, "mode": settings.meko_mode, "llm_mode": settings.llm_mode}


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


# Keep static assets mounted cleanly without shadowing /api routes
if (STATIC_DIR).exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if (DIST_DIR / "data").exists():
    app.mount("/data", StaticFiles(directory=str(DIST_DIR / "data")), name="data")
