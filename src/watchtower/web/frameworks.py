"""Real protocol-level framework runtimes (Prompt 12 L2 + L3).

Hard rules:
- Every run performs a real MCP ClientSession handshake (initialize -> tool calls)
  against Meko Cloud MCP (when configured) or loopback Watchtower MCP server
  subprocess, recording the server-issued `mcp_session_id` and returned IDs.
- All language generation calls the configured OpenAI-compatible LLM endpoint
  via `watchtower.web.llm_explain.get_live_llm_client()`. Zero canned responses.
- Errors return explicit `status: "error", executed: False, error: ...` payloads.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

import httpx

from watchtower.config import REPO_ROOT, load_settings
from watchtower.core100x.domain_eval import detect_sim_swap_ato
from watchtower.core100x.sql_hybrid import HybridSQLContext
from watchtower.web.agent_lab import find_decision_record
from watchtower.web.llm_explain import LLMProviderError, LLMUnavailableError, get_live_llm_client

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
        return "available" if importlib.util.find_spec(mod) is not None else "unavailable"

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
    t.join(timeout=45)
    if "err" in err_box:
        raise err_box["err"]
    return result_box.get("value")


def _extract_mcp_json(call_result: Any) -> dict[str, Any]:
    for item in getattr(call_result, "content", []) or []:
        txt = getattr(item, "text", None)
        if txt:
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, dict):
                    return parsed
                return {"data": parsed}
            except json.JSONDecodeError:
                return {"text": txt}
    return {}


def _extract_result_ids(payload: dict[str, Any]) -> list[str]:
    if isinstance(payload.get("result_ids"), list):
        return [str(x) for x in payload["result_ids"] if x]
    ids: list[str] = []
    for k in ("memory_id", "conversation_id", "id", "execution_id"):
        if payload.get(k):
            ids.append(str(payload[k]))
    for arr_key in ("hits", "results"):
        arr = payload.get(arr_key)
        if isinstance(arr, list):
            for it in arr:
                if isinstance(it, dict):
                    mid = it.get("memory_id") or it.get("id")
                    if mid:
                        ids.append(str(mid))
    return ids


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_http(url: str, timeout_s: float = 12.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = httpx.get(url, timeout=1.0)
            if r.status_code < 500:
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise TimeoutError(f"Loopback MCP server did not start at {url}")


async def _exec_cloud_mcp_session(
    *,
    profile: str,
    account: str,
    query: str,
    mcp_url: str,
    api_key: str,
    dp_id: str,
) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    headers = {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "ato-watchtower/1.0",
    }
    tool_calls: list[dict[str, Any]] = []
    async with (
        streamablehttp_client(mcp_url, headers=headers) as (read_s, write_s, get_sid),
        ClientSession(read_s, write_s) as session,
    ):
            await session.initialize()
            sid = get_sid() or ""
            if not sid:
                raise RuntimeError("Cloud MCP initialize returned empty mcp_session_id")

            t1 = time.perf_counter()
            conv_res = await session.call_tool(
                "conversation_create",
                {"datapack_id": dp_id, "title": f"watchtower_{profile}_{account}"},
            )
            conv_data = _extract_mcp_json(conv_res)
            conv_id = str(conv_data.get("id") or conv_data.get("conversation_id") or "")
            tool_calls.append(
                {
                    "name": "conversation_create",
                    "latency_ms": round((time.perf_counter() - t1) * 1000, 2),
                    "result_ids": [conv_id] if conv_id else [],
                }
            )

            t2 = time.perf_counter()
            search_res = await session.call_tool(
                "memory_search",
                {
                    "datapack_id": dp_id,
                    "conversation_id": conv_id,
                    "query": f"{account} {query}".strip(),
                    "limit": 5,
                },
            )
            search_data = _extract_mcp_json(search_res)
            mem_ids = _extract_result_ids(search_data)
            tool_calls.append(
                {
                    "name": "memory_search",
                    "latency_ms": round((time.perf_counter() - t2) * 1000, 2),
                    "result_ids": mem_ids,
                }
            )
            return {
                "mcp_session_id": sid,
                "endpoint": mcp_url,
                "transport": "streamable_http_cloud",
                "profile": profile,
                "conversation_id": conv_id,
                "tool_calls": tool_calls,
                "memory_ids": mem_ids,
                "raw_search": search_data,
            }


async def _exec_loopback_mcp_session(
    *,
    profile: str,
    account: str,
    query: str,
    agent_for_test: str | None = None,
) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    port = _free_port()
    url = f"http://127.0.0.1:{port}/mcp"
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "watchtower.mcp_server",
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_http(url)
        tool_calls: list[dict[str, Any]] = []
        async with (
            streamablehttp_client(url) as (read_s, write_s, get_sid),
            ClientSession(read_s, write_s) as session,
        ):
                await session.initialize()
                sid = get_sid() or ""
                if not sid:
                    raise RuntimeError("Loopback MCP initialize returned empty mcp_session_id")

                t1 = time.perf_counter()
                s_res = await session.call_tool(
                    "search_case_memory",
                    {"account": account, "query": query, "top_k": 5},
                )
                s_data = _extract_mcp_json(s_res)
                mem_ids = _extract_result_ids(s_data)
                tool_calls.append(
                    {
                        "name": "search_case_memory",
                        "latency_ms": round((time.perf_counter() - t1) * 1000, 2),
                        "result_ids": mem_ids,
                    }
                )

                agent_payload: dict[str, Any] = {}
                if agent_for_test:
                    t2 = time.perf_counter()
                    a_res = await session.call_tool(
                        "run_agent_test",
                        {"agent": agent_for_test, "scenario_id": "S1"},
                    )
                    agent_payload = _extract_mcp_json(a_res)
                    tool_calls.append(
                        {
                            "name": "run_agent_test",
                            "latency_ms": round((time.perf_counter() - t2) * 1000, 2),
                            "result_ids": _extract_result_ids(agent_payload),
                        }
                    )

                return {
                    "mcp_session_id": sid,
                    "endpoint": url,
                    "transport": "streamable_http_loopback",
                    "profile": profile,
                    "tool_calls": tool_calls,
                    "memory_ids": mem_ids,
                    "raw_search": s_data,
                    "agent_test": agent_payload,
                }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_mcp_client_session(
    *,
    profile: str,
    account: str,
    query: str,
    agent_for_test: str | None = None,
) -> dict[str, Any]:
    """Execute a real MCP ClientSession (cloud first, loopback Watchtower server fallback)."""
    settings = load_settings()
    if (
        settings.meko_mode == "cloud"
        and settings.meko_api_key
        and settings.meko_datapack_signals_id
    ):
        try:
            return _run_coro_sync(
                _exec_cloud_mcp_session(
                    profile=profile,
                    account=account,
                    query=query,
                    mcp_url=settings.meko_mcp_url,
                    api_key=settings.meko_api_key,
                    dp_id=settings.meko_datapack_signals_id,
                )
            )
        except Exception:
            pass
    return _run_coro_sync(
        _exec_loopback_mcp_session(
            profile=profile,
            account=account,
            query=query,
            agent_for_test=agent_for_test,
        )
    )


def run_langgraph_adjudication(
    *,
    account: str,
    sim_changed: bool,
    vel_5m: int,
    new_device: bool,
    sql_ctx: HybridSQLContext | None = None,
    use_mcp_session: bool = False,
) -> dict[str, Any]:
    """Run real LangGraph StateGraph calling real SQL queries + detector + optional MCP recall."""
    t0 = time.perf_counter()
    if importlib.util.find_spec("langgraph") is None:
        return {"status": "error", "executed": False, "runtime": "langgraph", "error": "langgraph package unavailable"}

    from typing import TypedDict

    from langgraph.graph import END, StateGraph  # type: ignore[import-not-found]

    sql_store = sql_ctx or HybridSQLContext()

    class AdjState(TypedDict):
        signals: list[str]
        sql_metrics: dict[str, Any]
        memory_ids: list[str]
        mcp_session_id: str
        endpoint: str
        tool_calls: list[dict[str, Any]]
        score: float
        verdict: str
        nodes: list[dict[str, Any]]

    def _collect(s: AdjState) -> AdjState:
        st = time.perf_counter()
        det = detect_sim_swap_ato(sim_changed=sim_changed, vel_5m=vel_5m, new_device=new_device)
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {
            **s,
            "signals": list(det["evidence"]),
            "nodes": [*s["nodes"], {"name": "collect_signals", "ms": ms, "signals": list(det["evidence"])}],
        }

    def _sql(s: AdjState) -> AdjState:
        st = time.perf_counter()
        now = datetime.now(UTC)
        vel = sql_store.velocity_windows(account, now)
        feat = sql_store.refresh_feature_store(account, now)
        metrics = {
            "vel_1m": int(vel["1m"]),
            "vel_5m": int(vel["5m"]),
            "vel_1h": int(vel["1h"]),
            **{k: v for k, v in feat.items()},
        }
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {
            **s,
            "sql_metrics": metrics,
            "nodes": [*s["nodes"], {"name": "sql_checks", "ms": ms, "sql_metrics": metrics}],
        }

    def _recall(s: AdjState) -> AdjState:
        st = time.perf_counter()
        if use_mcp_session:
            sess = run_mcp_client_session(
                profile="claude_code",
                account=account,
                query=f"sim_changed={sim_changed} vel_5m={vel_5m}",
            )
            mids = list(sess.get("memory_ids") or [])
            sid = str(sess.get("mcp_session_id") or "")
            ep = str(sess.get("endpoint") or "")
            tcs = list(sess.get("tool_calls") or [])
        else:
            mids = []
            sid = ""
            ep = ""
            tcs = []
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {
            **s,
            "memory_ids": mids,
            "mcp_session_id": sid,
            "endpoint": ep,
            "tool_calls": [*s["tool_calls"], *tcs],
            "nodes": [*s["nodes"], {"name": "pattern_recall", "ms": ms, "memory_ids": mids}],
        }

    def _score_and_verdict(s: AdjState) -> AdjState:
        st = time.perf_counter()
        det = detect_sim_swap_ato(sim_changed=sim_changed, vel_5m=vel_5m, new_device=new_device)
        ms = round((time.perf_counter() - st) * 1000, 3)
        return {
            **s,
            "score": float(det["score"]),
            "verdict": str(det["verdict"]),
            "nodes": [*s["nodes"], {"name": "verdict", "ms": ms, "verdict": det["verdict"], "score": det["score"]}],
        }

    g = StateGraph(AdjState)
    for name, fn in (
        ("collect_signals", _collect),
        ("sql_checks", _sql),
        ("pattern_recall", _recall),
        ("verdict", _score_and_verdict),
    ):
        g.add_node(name, fn)
    g.set_entry_point("collect_signals")
    g.add_edge("collect_signals", "sql_checks")
    g.add_edge("sql_checks", "pattern_recall")
    g.add_edge("pattern_recall", "verdict")
    g.add_edge("verdict", END)
    compiled = g.compile()
    final = compiled.invoke(
        {
            "signals": [],
            "sql_metrics": {},
            "memory_ids": [],
            "mcp_session_id": "",
            "endpoint": "",
            "tool_calls": [],
            "score": 0.0,
            "verdict": "ALLOW",
            "nodes": [],
        }
    )
    entry = {
        "status": "ok",
        "executed": True,
        "runtime": "langgraph",
        "account": account,
        "verdict": final["verdict"],
        "score": final["score"],
        "sql_metrics": final["sql_metrics"],
        "memory_ids": final["memory_ids"],
        "mcp_session_id": final["mcp_session_id"],
        "endpoint": final["endpoint"],
        "tool_calls": final["tool_calls"],
        "nodes": final["nodes"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
    record_langgraph_run(entry)
    return entry


def run_autogen_session(case_id: str = "fed_case_001", account: str = "acct_0001") -> tuple[int, dict[str, Any]]:
    """Run real AutoGen RoundRobinGroupChat over real MCP session + real LLM client."""
    if not _AUTOGEN_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "error": "AutoGen run already in progress"}
    t0 = time.perf_counter()
    try:
        try:
            llm_client = get_live_llm_client()
        except LLMUnavailableError as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "error": str(exc),
                "messages": [],
                "tool_calls": [],
            }

        try:
            mcp_sess = run_mcp_client_session(
                profile="cursor",
                account=account,
                query=f"case {case_id} device login takeover",
                agent_for_test="device_agent",
            )
        except Exception as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "error": f"MCP session failed: {type(exc).__name__}: {exc}",
                "messages": [],
                "tool_calls": [],
            }

        if not mcp_sess.get("mcp_session_id"):
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "error": "No server-issued mcp_session_id returned from MCP handshake.",
                "messages": [],
                "tool_calls": [],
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

        usage_totals = {"tokens_in": 0, "tokens_out": 0}
        tool_context = json.dumps(
            {
                "case_id": case_id,
                "account": account,
                "mcp_session_id": mcp_sess["mcp_session_id"],
                "memory_ids": mcp_sess.get("memory_ids", []),
                "agent_signals": (mcp_sess.get("agent_test") or {}).get("signals_human", []),
            }
        )

        class OpenAICompatAutoGenClient(ChatCompletionClient):
            def __init__(self, role_hint: str) -> None:
                self._role_hint = role_hint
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
                transcript = "\n".join(str(getattr(m, "content", "")) for m in messages[-4:])
                res = llm_client.complete(
                    system=(
                        f"You are {self._role_hint} in an ATO fraud review. "
                        "Cite ONLY the supplied MCP tool results, memory IDs, and case facts in 1-2 sentences."
                    ),
                    user=f"Tool results: {tool_context}\nConversation so far:\n{transcript}",
                )
                usage_totals["tokens_in"] += res.tokens_in
                usage_totals["tokens_out"] += res.tokens_out
                self._usage = RequestUsage(prompt_tokens=res.tokens_in, completion_tokens=res.tokens_out)
                return CreateResult(
                    finish_reason="stop",
                    content=res.text,
                    usage=self._usage,
                    cached=False,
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
                return usage_totals["tokens_in"]

            def remaining_tokens(self, messages: Sequence[LLMMessage], *, tools: Sequence[Tool | ToolSchema] = ()) -> int:
                return 4096

            @property
            def capabilities(self) -> ModelCapabilities:
                return {"vision": False, "function_calling": False, "json_output": False, "structured_output": False}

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
            a_login = AssistantAgent("login_watcher", model_client=OpenAICompatAutoGenClient("login_watcher"))
            a_device = AssistantAgent("device_watcher", model_client=OpenAICompatAutoGenClient("device_watcher"))
            a_lead = AssistantAgent("lead_investigator", model_client=OpenAICompatAutoGenClient("lead_investigator"))
            team = RoundRobinGroupChat(
                [a_login, a_device, a_lead],
                termination_condition=MaxMessageTermination(4),
            )
            task_result = await team.run(
                task=f"Review case {case_id} for {account} using tool memory IDs {mcp_sess.get('memory_ids', [])}."
            )
            return [
                {"source": str(getattr(m, "source", "system")), "content": str(getattr(m, "content", ""))}
                for m in task_result.messages
            ]

        try:
            msgs = _run_coro_sync(_execute())
        except Exception as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "autogen",
                "case_id": case_id,
                "mcp_session_id": mcp_sess["mcp_session_id"],
                "endpoint": mcp_sess["endpoint"],
                "tool_calls": mcp_sess["tool_calls"],
                "error": f"LLM/AutoGen error: {type(exc).__name__}: {exc}",
                "messages": [],
            }

        entry = {
            "status": "ok",
            "executed": True,
            "framework": "autogen",
            "case_id": case_id,
            "account": account,
            "mcp_session_id": mcp_sess["mcp_session_id"],
            "endpoint": mcp_sess["endpoint"],
            "transport": mcp_sess["transport"],
            "tool_calls": mcp_sess["tool_calls"],
            "memory_ids": mcp_sess.get("memory_ids", []),
            "model": llm_client.model,
            "usage": usage_totals,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "messages": msgs,
        }
        _EXECUTIONS["autogen"].appendleft(entry)
        return 200, entry
    finally:
        _AUTOGEN_LOCK.release()


def run_crewai_investigation(decision_id: str = "latest", account: str = "acct_0001") -> tuple[int, dict[str, Any]]:
    """Run real CrewAI Crew/Agent/Task over real MCP session + SQL store + real LLM."""
    if not _CREWAI_LOCK.acquire(blocking=False):
        return 409, {"status": "busy", "executed": False, "error": "CrewAI run already in progress"}
    t0 = time.perf_counter()
    try:
        try:
            llm_client = get_live_llm_client()
        except (LLMUnavailableError, LLMProviderError) as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "crewai",
                "decision_id": decision_id,
                "error": str(exc),
                "tasks": [],
                "tool_calls": [],
            }

        try:
            mcp_sess = run_mcp_client_session(
                profile="watchtower_custom",
                account=account,
                query=f"decision {decision_id} evidence",
                agent_for_test="lead_investigator",
            )
        except Exception as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "crewai",
                "decision_id": decision_id,
                "error": f"MCP session failed: {type(exc).__name__}: {exc}",
                "tasks": [],
                "tool_calls": [],
            }

        decision_rec = find_decision_record(decision_id) if decision_id != "latest" else None
        tool_evidence = {
            "decision_id": decision_id,
            "account": account,
            "mcp_session_id": mcp_sess["mcp_session_id"],
            "memory_ids": mcp_sess.get("memory_ids", []),
            "decision": decision_rec,
            "lead_test": (mcp_sess.get("agent_test") or {}).get("decision"),
        }

        from crewai import Agent, BaseLLM, Crew, Process, Task  # type: ignore[import-not-found]

        usage_totals = {"tokens_in": 0, "tokens_out": 0}

        class OpenAICompatCrewLLM(BaseLLM):
            def __init__(self) -> None:
                super().__init__(model=llm_client.model)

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
                role = str(getattr(from_agent, "role", "investigator"))
                res = llm_client.complete(
                    system=(
                        f"You are {role} reviewing an ATO decision. "
                        "Ground every sentence strictly in the provided MCP memory IDs and decision record."
                    ),
                    user=f"Evidence: {json.dumps(tool_evidence)}\nPrompt: {messages}",
                )
                usage_totals["tokens_in"] += res.tokens_in
                usage_totals["tokens_out"] += res.tokens_out
                return res.text

        try:
            llm = OpenAICompatCrewLLM()
            analyst = Agent(
                role="Evidence Analyst",
                goal="Verify cross-channel fraud clues from MCP memory results.",
                backstory="Watchtower specialist verifying session memory IDs and SQL evidence.",
                llm=llm,
                verbose=False,
                allow_delegation=False,
            )
            lead = Agent(
                role="Lead Investigator",
                goal="Summarize the deterministic verdict citing real memory IDs.",
                backstory="Watchtower decision lead preserving exact evidence chains.",
                llm=llm,
                verbose=False,
                allow_delegation=False,
            )
            t1 = Task(
                description=f"List verified clues for {decision_id} citing memory IDs {mcp_sess.get('memory_ids', [])}.",
                expected_output="One concise evidence summary.",
                agent=analyst,
            )
            t2 = Task(
                description=f"Explain the final verdict for {decision_id} using the verified clues.",
                expected_output="One concise grounded verdict rationale.",
                agent=lead,
            )
            crew = Crew(agents=[analyst, lead], tasks=[t1, t2], process=Process.sequential, verbose=False)
            result = crew.kickoff()
            tasks_out = [
                {"agent": "Evidence Analyst", "output": str(getattr(t1, "output", ""))},
                {"agent": "Lead Investigator", "output": str(getattr(t2, "output", "")) or str(result)},
            ]
        except Exception as exc:
            return 502, {
                "status": "error",
                "executed": False,
                "framework": "crewai",
                "decision_id": decision_id,
                "mcp_session_id": mcp_sess["mcp_session_id"],
                "endpoint": mcp_sess["endpoint"],
                "tool_calls": mcp_sess["tool_calls"],
                "error": f"LLM/CrewAI error: {type(exc).__name__}: {exc}",
                "tasks": [],
            }

        entry = {
            "status": "ok",
            "executed": True,
            "framework": "crewai",
            "decision_id": decision_id,
            "account": account,
            "mcp_session_id": mcp_sess["mcp_session_id"],
            "endpoint": mcp_sess["endpoint"],
            "transport": mcp_sess["transport"],
            "tool_calls": mcp_sess["tool_calls"],
            "memory_ids": mcp_sess.get("memory_ids", []),
            "model": llm_client.model,
            "usage": usage_totals,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "tasks": tasks_out,
            "summary": str(result),
        }
        _EXECUTIONS["crewai"].appendleft(entry)
        return 200, entry
    finally:
        _CREWAI_LOCK.release()
