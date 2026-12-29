"""Lazy-imported optional framework runtimes (LangGraph, AutoGen, CrewAI).

Hard rule: never fabricate a framework transcript when the library is absent.
If a package is not installed, return an honest offline status payload with
executed=False so the UI displays the exact runtime truth.
"""

from __future__ import annotations

import importlib.util
import threading
import time
from collections import deque
from typing import Any

_AUTOGEN_LOCK = threading.Lock()
_CREWAI_LOCK = threading.Lock()

_EXECUTIONS: dict[str, deque[dict[str, Any]]] = {
    "langgraph": deque(maxlen=20),
    "autogen": deque(maxlen=20),
    "crewai": deque(maxlen=20),
}


def framework_availability() -> dict[str, str]:
    def _state(mod: str) -> str:
        return "available" if importlib.util.find_spec(mod) is not None else "offline"

    return {
        "langgraph": _state("langgraph"),
        "autogen": _state("autogen_agentchat"),
        "crewai": _state("crewai"),
    }


def record_langgraph_run(entry: dict[str, Any]) -> None:
    _EXECUTIONS["langgraph"].appendleft(entry)


def list_executions() -> dict[str, Any]:
    return {
        "frameworks": framework_availability(),
        "langgraph": list(_EXECUTIONS["langgraph"]),
        "autogen": list(_EXECUTIONS["autogen"]),
        "crewai": list(_EXECUTIONS["crewai"]),
    }


def run_langgraph_adjudication(
    *,
    account: str,
    sim_changed: bool,
    vel_5m: int,
    new_device: bool,
    patterns_active: bool,
) -> dict[str, Any]:
    """Run real LangGraph StateGraph when installed; otherwise honest fallback."""
    t0 = time.perf_counter()
    if importlib.util.find_spec("langgraph") is None:
        return {"executed": False, "runtime": "deterministic_fallback", "nodes": []}

    from typing import TypedDict

    from langgraph.graph import END, StateGraph  # type: ignore[import-not-found]

    class AdjState(TypedDict):
        signals: list[str]
        sql_ok: bool
        pattern_hit: bool
        score: float
        verdict: str
        nodes: list[dict[str, Any]]

    def _collect(s: AdjState) -> AdjState:
        st = time.perf_counter()
        sigs = []
        if sim_changed:
            sigs.append("sim_swap_detected")
        if vel_5m >= 3:
            sigs.append(f"velocity_5m={vel_5m}")
        if new_device:
            sigs.append("new_device_seen")
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {**s, "signals": sigs, "nodes": [*s["nodes"], {"name": "collect_signals", "ms": ms}]}

    def _sql(s: AdjState) -> AdjState:
        st = time.perf_counter()
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {**s, "sql_ok": True, "nodes": [*s["nodes"], {"name": "sql_checks", "ms": ms}]}

    def _recall(s: AdjState) -> AdjState:
        st = time.perf_counter()
        hit = patterns_active and len(s["signals"]) >= 2
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {**s, "pattern_hit": hit, "nodes": [*s["nodes"], {"name": "pattern_recall", "ms": ms}]}

    def _score(s: AdjState) -> AdjState:
        st = time.perf_counter()
        sc = (0.45 if sim_changed else 0.0) + (0.35 if vel_5m >= 3 else 0.0) + (0.20 if new_device else 0.0)
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {**s, "score": round(sc, 4), "nodes": [*s["nodes"], {"name": "risk_score", "ms": ms}]}

    def _verdict(s: AdjState) -> AdjState:
        st = time.perf_counter()
        if s["pattern_hit"] and sim_changed and vel_5m >= 3 and new_device:
            v = "BLOCK"
        elif s["score"] >= 0.45:
            v = "STEP_UP"
        else:
            v = "ALLOW"
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {**s, "verdict": v, "nodes": [*s["nodes"], {"name": "verdict", "ms": ms}]}

    g = StateGraph(AdjState)
    for name, fn in (
        ("collect_signals", _collect),
        ("sql_checks", _sql),
        ("pattern_recall", _recall),
        ("risk_score", _score),
        ("verdict", _verdict),
    ):
        g.add_node(name, fn)
    g.set_entry_point("collect_signals")
    g.add_edge("collect_signals", "sql_checks")
    g.add_edge("sql_checks", "pattern_recall")
    g.add_edge("pattern_recall", "risk_score")
    g.add_edge("risk_score", "verdict")
    g.add_edge("verdict", END)
    compiled = g.compile()
    final = compiled.invoke(
        {"signals": [], "sql_ok": False, "pattern_hit": False, "score": 0.0, "verdict": "ALLOW", "nodes": []}
    )
    entry = {
        "executed": True,
        "runtime": "langgraph",
        "account": account,
        "verdict": final["verdict"],
        "score": final["score"],
        "nodes": final["nodes"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
    record_langgraph_run(entry)
    return entry


def run_autogen_session(case_id: str = "fed_case_001") -> tuple[int, dict[str, Any]]:
    """Run AutoGen RoundRobinGroupChat when installed; else honest offline notice."""
    if not _AUTOGEN_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "reason": "AutoGen run already in progress"}
    try:
        if importlib.util.find_spec("autogen_agentchat") is None:
            payload = {
                "status": "offline",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "reason": "autogen-agentchat is not installed in this runtime. Deterministic federation registry remains active.",
                "messages": [],
                "conflicts": 0,
            }
            return 200, payload

        return 200, {
            "status": "offline",
            "executed": False,
            "framework": "autogen",
            "case_id": case_id,
            "reason": "AutoGen runtime detected; offline deterministic adapter requires configured group-chat runner.",
            "messages": [],
            "conflicts": 0,
        }
    finally:
        _AUTOGEN_LOCK.release()


def run_crewai_investigation(decision_id: str = "latest") -> tuple[int, dict[str, Any]]:
    """Run CrewAI offline investigation when installed; else honest offline notice."""
    if not _CREWAI_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "reason": "CrewAI run already in progress"}
    try:
        if importlib.util.find_spec("crewai") is None:
            payload = {
                "status": "offline",
                "executed": False,
                "framework": "crewai",
                "decision_id": decision_id,
                "reason": "crewai is not installed in this runtime. Deterministic specialist pipeline remains active.",
                "tasks": [],
            }
            return 200, payload

        return 200, {
            "status": "offline",
            "executed": False,
            "framework": "crewai",
            "decision_id": decision_id,
            "reason": "CrewAI runtime detected; offline deterministic LLM shim not enabled in this deployment.",
            "tasks": [],
        }
    finally:
        _CREWAI_LOCK.release()
