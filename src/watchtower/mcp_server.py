"""ATO Watchtower MCP Server (Prompt 12 L1).

Connect any standard MCP client (Claude Code, Cursor, generic SDK client) over
stdio or Streamable HTTP. Every tool calls the exact same engine, store, and
adapter helpers used by the FastAPI Control Room.

Usage:
    python -m watchtower.mcp_server                        # stdio (default)
    python -m watchtower.mcp_server --transport streamable-http --port 8765
"""

from __future__ import annotations

import argparse
import os
from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from pydantic import BaseModel, Field

from watchtower.web.agent_lab import find_decision_record
from watchtower.web.agent_lab import run_agent_test as _run_agent_test
from watchtower.web.agent_lab import search_case_memory as _search_case_memory
from watchtower.web.live import get_live_engine
from watchtower.web.llm_explain import LLMProviderError, LLMUnavailableError, explain_with_llm

mcp = FastMCP(
    "ato-watchtower",
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=int(os.getenv("MCP_PORT", "8765")),
)


@mcp.tool()
def list_agents() -> list[dict[str, Any]]:
    """List all 5 real Watchtower agent classes, channels, checks, and live stats."""
    return get_live_engine().agent_registry()


@mcp.tool()
def run_agent_test(agent: str, scenario_id: str = "S1") -> dict[str, Any]:
    """Run one specialist's real on_event (or Lead Investigator adjudicate) on a scenario."""
    return _run_agent_test(agent, scenario_id)


@mcp.tool()
def search_case_memory(account: str, query: str, top_k: int = 5) -> dict[str, Any]:
    """Search governed shared memory via the configured Meko adapter and return memory IDs."""
    return _search_case_memory(account, query, top_k=top_k)


@mcp.tool()
def get_decision(decision_id: str) -> dict[str, Any]:
    """Fetch a trace or live decision record by decision_id."""
    rec = find_decision_record(decision_id)
    if rec is None:
        return {"found": False, "decision_id": decision_id, "error": "Decision not found"}
    return {"found": True, "decision": rec}


@mcp.tool()
def explain_decision(decision_id: str) -> dict[str, Any]:
    """Explain a deterministic decision using the configured OpenAI-compatible LLM."""
    rec = find_decision_record(decision_id)
    if rec is None:
        return {"ok": False, "decision_id": decision_id, "error": "Decision not found"}
    verdict = str(rec.get("action") or rec.get("verdict") or "ALLOW").upper()
    evidence = list(rec.get("evidence") or rec.get("claims") or rec.get("evidence_event_ids") or [])
    try:
        out = explain_with_llm(verdict=verdict, evidence=[str(e) for e in evidence], context={"decision_id": decision_id})
        return {"ok": True, "decision_id": decision_id, **out}
    except (LLMUnavailableError, LLMProviderError) as exc:
        return {"ok": False, "decision_id": decision_id, "verdict": verdict, "error": str(exc)}


@mcp.tool()
def run_demo_beat(beat: str) -> dict[str, Any]:
    """Execute one live engine beat: normal, sim_swap, poison, leak, wipe, or restore."""
    key = beat.strip().lower()
    eng = get_live_engine()
    if key == "normal":
        return eng.trigger_attack("normal")
    if key in ("sim_swap", "simswap"):
        return eng.trigger_attack("sim_swap")
    if key in ("poison", "poisoning"):
        return eng.trigger_attack("poisoning")
    if key in ("leak", "leakage"):
        return eng.trigger_attack("leakage")
    if key == "wipe":
        return eng.clear_account_memory("acct_demo_mcp")
    if key == "restore":
        return eng.restore_account_memory("acct_demo_mcp")
    raise ValueError(f"Unknown beat '{beat}'. Expected: normal, sim_swap, poison, leak, wipe, restore")


@mcp.tool()
def forget_account(account: str) -> dict[str, Any]:
    """Erase shared memory context for one account (live memory-wipe control)."""
    return get_live_engine().clear_account_memory(account)


@mcp.tool()
def restore_account(account: str) -> dict[str, Any]:
    """Restore shared memory context for one account."""
    return get_live_engine().restore_account_memory(account)


# Prompt 13 P5: MCP++ Resources & Prompt
@mcp.resource("watchtower://agents")
def resource_agents() -> str:
    import json

    return json.dumps(get_live_engine().agent_registry(), indent=2)


@mcp.resource("watchtower://benchmark/summary")
def resource_benchmark_summary() -> str:
    from watchtower.config import REPO_ROOT

    p = REPO_ROOT / "out" / "benchmark_100x" / "three_way.json"
    if p.exists():
        return p.read_text(encoding="utf-8")
    return '{"error": "benchmark artifact not found"}'


@mcp.resource("watchtower://case/{account}")
def resource_case_graph(account: str) -> str:
    import json

    from watchtower.web.case_graph import build_case_graph

    return json.dumps(build_case_graph(account), indent=2)


@mcp.prompt()
def explain_takeover_playbook(account: str = "acct_0001") -> str:
    """Grounded investigation prompt combining case graph context and rules."""
    return (
        f"Investigate potential account takeover on {account}. "
        f"First read resource watchtower://case/{account} and watchtower://benchmark/summary. "
        "Explain the deterministic verdict strictly using returned event IDs, SQL counts, and memory IDs. "
        "Never override the verdict."
    )


class StepUpConfirmation(BaseModel):
    confirm_block: bool = Field(description="True to approve BLOCK; False to decline and keep paused.")
    note: str = Field(default="", description="Optional reviewer rationale.")


@mcp.tool()
async def resolve_step_up(thread_id: str, ctx: Context) -> dict[str, Any]:
    """Resolve an interrupted STEP_UP thread via MCP 2025-11-25 elicitation."""
    from watchtower.web.durable_a2a import DurableHitlStore

    store = DurableHitlStore()
    thr = store.get_thread(thread_id)
    if thr is None:
        return {"ok": False, "thread_id": thread_id, "error": f"Unknown thread_id: {thread_id}"}
    if thr["status"] != "INTERRUPTED":
        return {"ok": True, "thread_id": thread_id, "status": thr["status"], "final_verdict": thr["final_verdict"]}

    try:
        elicit_res = await ctx.elicit(
            message=f"Approve BLOCK for paused STEP_UP thread {thread_id} (account={thr['account']})?",
            schema=StepUpConfirmation,
        )
    except Exception as exc:
        return {
            "ok": False,
            "thread_id": thread_id,
            "status": "INTERRUPTED",
            "elicitation_supported": False,
            "error": str(exc),
        }

    action = getattr(elicit_res, "action", "decline")
    data = getattr(elicit_res, "data", None)
    if action == "accept" and data is not None and bool(getattr(data, "confirm_block", False)):
        resumed = store.resume(thread_id=thread_id, decision="approve", note=str(getattr(data, "note", "")))
        return {"ok": True, "elicitation_action": "accept", **resumed}
    return {
        "ok": True,
        "elicitation_action": str(action),
        "thread_id": thread_id,
        "account": thr["account"],
        "status": "INTERRUPTED",
        "pending_verdict": thr["pending_verdict"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the ATO Watchtower MCP server.")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="HTTP port (default: 8765)")
    args = parser.parse_args()
    mcp.settings.host = args.host
    mcp.settings.port = args.port
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
