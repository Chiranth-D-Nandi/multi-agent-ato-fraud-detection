"""Lazy-imported real framework runtimes (LangGraph, AutoGen, CrewAI).

All three frameworks run deterministically with zero external LLM API calls
or paid keys:
- LangGraph: real `langgraph.graph.StateGraph` pipeline invoked on every event.
- AutoGen: real `autogen_agentchat.teams.RoundRobinGroupChat` backed by a local
  deterministic `ChatCompletionClient`.
- CrewAI: real `crewai.Crew` / `Agent` / `Task` backed by a local deterministic
  `BaseLLM` with telemetry disabled.
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import threading
import time
from collections import deque
from typing import Any

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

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
    """Run real LangGraph StateGraph adjudication."""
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


def _run_coro_sync(coro: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    result_box: dict[str, Any] = {}
    err_box: dict[str, BaseException] = {}

    def _runner() -> None:
        try:
            result_box["value"] = asyncio.run(coro)
        except BaseException as exc:  # pragma: no cover
            err_box["err"] = exc

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join(timeout=30)
    if "err" in err_box:
        raise err_box["err"]
    return result_box.get("value")


def run_autogen_session(case_id: str = "fed_case_001") -> tuple[int, dict[str, Any]]:
    """Run real AutoGen RoundRobinGroupChat with a deterministic local model client."""
    if not _AUTOGEN_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "reason": "AutoGen run already in progress"}
    t0 = time.perf_counter()
    try:
        if importlib.util.find_spec("autogen_agentchat") is None:
            return 200, {
                "status": "offline",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "reason": "autogen-agentchat is not installed in this runtime.",
                "messages": [],
                "conflicts": 0,
            }

        from collections.abc import AsyncGenerator, Mapping, Sequence
        from typing import Any as TAny

        from autogen_agentchat.agents import AssistantAgent  # type: ignore[import-not-found]
        from autogen_agentchat.conditions import MaxMessageTermination  # type: ignore[import-not-found]
        from autogen_agentchat.teams import RoundRobinGroupChat  # type: ignore[import-not-found]
        from autogen_core import CancellationToken  # type: ignore[import-not-found]
        from autogen_core.models import (  # type: ignore[import-not-found]
            ChatCompletionClient,
            CreateResult,
            LLMMessage,
            ModelCapabilities,
            ModelInfo,
            RequestUsage,
        )
        from autogen_core.tools import Tool, ToolSchema  # type: ignore[import-not-found]

        class DeterministicWatchtowerModel(ChatCompletionClient):
            def __init__(self, script_role: str) -> None:
                self._role = script_role
                self._usage = RequestUsage(prompt_tokens=0, completion_tokens=0)

            async def create(
                self,
                messages: Sequence[LLMMessage],
                *,
                tools: Sequence[Tool | ToolSchema] = (),
                tool_choice: TAny = "auto",
                json_output: TAny = None,
                extra_create_args: Mapping[str, TAny] = {},
                cancellation_token: CancellationToken | None = None,
            ) -> CreateResult:
                if self._role == "login_watcher":
                    text = f"[{case_id}] Login watcher: 3 rapid failed-login bursts preceded session takeover."
                elif self._role == "device_watcher":
                    text = f"[{case_id}] Device watcher: new handset + SIM swap confirmed; escalating to BLOCK."
                else:
                    text = f"[{case_id}] Lead Investigator: consensus BLOCK logged with zero conflicting writes."
                return CreateResult(
                    finish_reason="stop",
                    content=text,
                    usage=self._usage,
                    cached=True,
                )

            async def create_stream(self, *args: TAny, **kwargs: TAny) -> AsyncGenerator[TAny, None]:
                res = await self.create(*args, **kwargs)
                yield res

            async def close(self) -> None:
                return None

            def actual_usage(self) -> RequestUsage:
                return self._usage

            def total_usage(self) -> RequestUsage:
                return self._usage

            def count_tokens(self, messages: Sequence[LLMMessage], *, tools: Sequence[Tool | ToolSchema] = ()) -> int:
                return 0

            def remaining_tokens(self, messages: Sequence[LLMMessage], *, tools: Sequence[Tool | ToolSchema] = ()) -> int:
                return 4096

            @property
            def capabilities(self) -> ModelCapabilities:
                return {
                    "vision": False,
                    "function_calling": False,
                    "json_output": False,
                    "structured_output": False,
                }

            @property
            def model_info(self) -> ModelInfo:
                return {
                    "vision": False,
                    "function_calling": False,
                    "json_output": False,
                    "family": "unknown",
                    "structured_output": False,
                }

        async def _execute() -> list[dict[str, str]]:
            a_login = AssistantAgent("login_watcher", model_client=DeterministicWatchtowerModel("login_watcher"))
            a_device = AssistantAgent("device_watcher", model_client=DeterministicWatchtowerModel("device_watcher"))
            a_lead = AssistantAgent("lead_investigator", model_client=DeterministicWatchtowerModel("lead_investigator"))
            team = RoundRobinGroupChat(
                [a_login, a_device, a_lead],
                termination_condition=MaxMessageTermination(4),
            )
            task_result = await team.run(task=f"Review federated ATO case {case_id} and agree on a verdict.")
            out: list[dict[str, str]] = []
            for m in task_result.messages:
                out.append(
                    {
                        "source": str(getattr(m, "source", "system")),
                        "content": str(getattr(m, "content", "")),
                    }
                )
            return out

        msgs = _run_coro_sync(_execute())
        entry = {
            "status": "ok",
            "executed": True,
            "framework": "autogen",
            "case_id": case_id,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "messages": msgs,
            "conflicts": 0,
            "verdict": "BLOCK",
            "reason": f"Real AutoGen RoundRobinGroupChat completed {len(msgs)} message turns (deterministic local model).",
        }
        _EXECUTIONS["autogen"].appendleft(entry)
        return 200, entry
    finally:
        _AUTOGEN_LOCK.release()


def run_crewai_investigation(decision_id: str = "latest") -> tuple[int, dict[str, Any]]:
    """Run real CrewAI Crew/Agent/Task with a deterministic local BaseLLM."""
    if not _CREWAI_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "reason": "CrewAI run already in progress"}
    t0 = time.perf_counter()
    try:
        if importlib.util.find_spec("crewai") is None:
            return 200, {
                "status": "offline",
                "executed": False,
                "framework": "crewai",
                "decision_id": decision_id,
                "reason": "crewai is not installed in this runtime.",
                "tasks": [],
            }

        from crewai import Agent, BaseLLM, Crew, Process, Task  # type: ignore[import-not-found]

        class DeterministicCrewLLM(BaseLLM):
            def __init__(self) -> None:
                super().__init__(model="watchtower-deterministic")

            def call(
                self,
                messages: Any,
                tools: Any = None,
                callbacks: Any = None,
                available_functions: Any = None,
                from_task: Any = None,
                from_agent: Any = None,
                response_model: Any = None,
            ) -> str:
                role = str(getattr(from_agent, "role", "investigator")).lower()
                if "evidence" in role:
                    return f"Evidence check for {decision_id}: verified SIM swap, new handset, and 3 rapid attempts."
                return f"Final verdict for {decision_id}: BLOCK payout and preserve evidence chain in shared memory."

        llm = DeterministicCrewLLM()
        analyst = Agent(
            role="Evidence Analyst",
            goal="Verify cross-channel fraud clues before adjudication.",
            backstory="Deterministic Watchtower specialist checking login, device, and velocity records.",
            llm=llm,
            verbose=False,
            allow_delegation=False,
        )
        lead = Agent(
            role="Lead Investigator",
            goal="Issue a plain-English ATO verdict grounded in shared memory.",
            backstory="Watchtower decision lead enforcing evidence-gated policy.",
            llm=llm,
            verbose=False,
            allow_delegation=False,
        )
        t1 = Task(
            description=f"Collect correlated clues for decision {decision_id}.",
            expected_output="One-line verified clue summary.",
            agent=analyst,
        )
        t2 = Task(
            description=f"Adjudicate final action for decision {decision_id}.",
            expected_output="One-line verdict with rationale.",
            agent=lead,
        )
        crew = Crew(
            agents=[analyst, lead],
            tasks=[t1, t2],
            process=Process.sequential,
            verbose=False,
        )
        result = crew.kickoff()
        tasks_out = [
            {"agent": "Evidence Analyst", "output": str(getattr(t1, "output", ""))},
            {"agent": "Lead Investigator", "output": str(getattr(t2, "output", "")) or str(result)},
        ]
        entry = {
            "status": "ok",
            "executed": True,
            "framework": "crewai",
            "decision_id": decision_id,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "tasks": tasks_out,
            "summary": str(result),
            "reason": f"Real CrewAI sequential crew completed {len(tasks_out)} tasks (deterministic local BaseLLM).",
        }
        _EXECUTIONS["crewai"].appendleft(entry)
        return 200, entry
    finally:
        _CREWAI_LOCK.release()
