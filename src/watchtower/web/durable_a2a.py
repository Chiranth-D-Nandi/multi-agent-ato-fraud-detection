"""Prompt 14 Phase 3: Durable HITL Checkpoints + A2A v1.0 Protocol Server."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT
from watchtower.web.agent_lab import run_agent_test
from watchtower.web.domain_science import detect_rings
from watchtower.web.live import get_live_engine

_HITL_DB = REPO_ROOT / "data" / "hitl_checkpoints.db"
_HITL_LOCK = threading.Lock()


class DurableHitlStore:
    """SQLite-persisted HITL thread state surviving process restarts."""

    def __init__(self, db_path: Path = _HITL_DB) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path), check_same_thread=False)

    def _init(self) -> None:
        with _HITL_LOCK, self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_threads (
                    thread_id TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pending_verdict TEXT NOT NULL,
                    final_verdict TEXT,
                    reviewer_note TEXT,
                    state_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def interrupt_stepup(self, *, account: str, thread_id: str | None = None, state: dict[str, Any] | None = None) -> dict[str, Any]:
        tid = (thread_id or f"thr_{account}_{uuid.uuid4().hex[:8]}")[:250]
        now = datetime.now(UTC).isoformat()
        payload = dict(state or {"account": account, "initial_verdict": "STEP_UP"})
        with _HITL_LOCK, self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO hitl_threads(thread_id, account, status, pending_verdict, final_verdict, reviewer_note, state_json, created_at, updated_at)
                VALUES (?, ?, 'INTERRUPTED', 'STEP_UP', NULL, NULL, ?, ?, ?)
                """,
                (tid, account, json.dumps(payload), now, now),
            )
            conn.commit()
        return {
            "thread_id": tid,
            "account": account,
            "status": "INTERRUPTED",
            "pending_verdict": "STEP_UP",
            "state": payload,
            "updated_at": now,
        }

    def get_thread(self, thread_id: str) -> dict[str, Any] | None:
        with _HITL_LOCK, self._conn() as conn:
            row = conn.execute(
                "SELECT thread_id, account, status, pending_verdict, final_verdict, reviewer_note, state_json, updated_at FROM hitl_threads WHERE thread_id = ?",
                (thread_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "thread_id": row[0],
            "account": row[1],
            "status": row[2],
            "pending_verdict": row[3],
            "final_verdict": row[4],
            "reviewer_note": row[5],
            "state": json.loads(row[6]),
            "updated_at": row[7],
        }

    def resume(self, *, thread_id: str, decision: str, note: str = "") -> dict[str, Any]:
        existing = self.get_thread(thread_id)
        if existing is None:
            raise KeyError(f"Unknown thread_id: {thread_id}")
        dec_norm = decision.strip().lower()
        final = "BLOCK" if dec_norm in ("approve", "block", "confirm_fraud") else "ALLOW"
        now = datetime.now(UTC).isoformat()
        with _HITL_LOCK, self._conn() as conn:
            conn.execute(
                "UPDATE hitl_threads SET status='COMPLETED', final_verdict=?, reviewer_note=?, updated_at=? WHERE thread_id=?",
                (final, note, now, thread_id),
            )
            conn.commit()
        return {
            "thread_id": thread_id,
            "account": existing["account"],
            "status": "COMPLETED",
            "resume_decision": dec_norm,
            "final_verdict": final,
            "reviewer_note": note,
            "updated_at": now,
        }


# A2A v1.0 Protocol Server
_TASKS_LOCK = threading.Lock()
_TASKS: OrderedDict[str, dict[str, Any]] = OrderedDict()
_MAX_TASKS = 200


def build_agent_card() -> dict[str, Any]:
    api_key_enabled = bool(os.getenv("A2A_API_KEY", "").strip())
    return {
        "name": "ATO Watchtower Investigator",
        "version": "1.0.0",
        "description": "Multi-agent account takeover investigator with governed shared memory, ring detection, and explainable verdicts.",
        "supportedInterfaces": [
            {
                "url": "/a2a",
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {"streaming": True},
        "skills": [
            {"id": "investigate-account", "name": "Investigate Account", "description": "Check rings, velocity, and issue deterministic verdict."},
            {"id": "explain-decision", "name": "Explain Decision", "description": "Narrate deterministic evidence via routed Groq LLM."},
            {"id": "run-agent-test", "name": "Run Agent Test", "description": "Run a single specialist agent on a scenario."},
        ],
        "securitySchemes": {
            "apiKey": {
                "type": "apiKey",
                "in": "header",
                "name": "X-A2A-API-Key",
                "required": api_key_enabled,
            }
        },
    }


def _store_task(task: dict[str, Any]) -> dict[str, Any]:
    with _TASKS_LOCK:
        _TASKS[task["id"]] = task
        _TASKS.move_to_end(task["id"])
        while len(_TASKS) > _MAX_TASKS:
            _TASKS.popitem(last=False)
    return task


def handle_a2a_jsonrpc(payload: dict[str, Any]) -> dict[str, Any]:
    req_id = payload.get("id", 1)
    method = str(payload.get("method") or "")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    if method == "SendMessage":
        msg = params.get("message") if isinstance(params.get("message"), dict) else {}
        parts = msg.get("parts") if isinstance(msg.get("parts"), list) else []
        account = ""
        skill = str(params.get("skill") or "investigate-account")
        for p in parts:
            if isinstance(p, dict):
                if p.get("account"):
                    account = str(p["account"])
                elif isinstance(p.get("data"), dict) and p["data"].get("account"):
                    account = str(p["data"]["account"])
        if not account:
            tid = f"task_{uuid.uuid4().hex[:10]}"
            task = {
                "id": tid,
                "status": {"state": "INPUT_REQUIRED", "message": "Provide 'account' inside message.parts[0].data.account."},
                "artifacts": [],
                "created_at": datetime.now(UTC).isoformat(),
            }
            return {"jsonrpc": "2.0", "id": req_id, "result": _store_task(task)}

        t0 = time.perf_counter()
        tid = f"task_{uuid.uuid4().hex[:10]}"
        snap = get_live_engine().snapshot()
        ring_info = detect_rings(snap.get("recent_events", []))
        agent_run = run_agent_test("lead_investigator", "S1")
        verdict = (agent_run.get("decision") or {}).get("action", "ALLOW")
        task = {
            "id": tid,
            "skill": skill,
            "account": account,
            "status": {"state": "COMPLETED", "timestamp": datetime.now(UTC).isoformat()},
            "artifacts": [
                {
                    "name": "investigation_result",
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "account": account,
                                "verdict": verdict,
                                "execution_id": agent_run["execution_id"],
                                "ring_count": ring_info["ring_count"],
                                "signals": agent_run["signals_human"],
                                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                            },
                        }
                    ],
                }
            ],
            "created_at": datetime.now(UTC).isoformat(),
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": _store_task(task)}

    if method == "GetTask":
        tid = str(params.get("id") or "")
        with _TASKS_LOCK:
            task = _TASKS.get(tid)
        if not task:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32004, "message": f"Task {tid} not found"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": task}

    if method == "ListTasks":
        limit = max(1, min(100, int(params.get("limit", 20))))
        with _TASKS_LOCK:
            items = list(reversed(_TASKS.values()))[:limit]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tasks": items, "count": len(items)}}

    if method == "CancelTask":
        tid = str(params.get("id") or "")
        with _TASKS_LOCK:
            task = _TASKS.get(tid)
            if not task:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32004, "message": f"Task {tid} not found"}}
            task["status"] = {"state": "CANCELED", "timestamp": datetime.now(UTC).isoformat()}
        return {"jsonrpc": "2.0", "id": req_id, "result": task}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
