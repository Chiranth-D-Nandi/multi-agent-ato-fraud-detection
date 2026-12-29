"""Smoke test for Watchtower MCP Server using official python mcp ClientSession over streamable HTTP.

Usage:
    python scripts/mcp_smoke.py                    # spawns local server subprocess
    python scripts/mcp_smoke.py --url http://127.0.0.1:8765/mcp
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

ROOT = Path(__file__).resolve().parents[1]


def _wait_for_port(url: str, timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = httpx.get(url, timeout=1.0)
            if r.status_code < 500:
                return
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"MCP server did not become ready at {url} within {timeout_s}s")


def _extract_json(call_result: Any) -> Any:
    for item in getattr(call_result, "content", []) or []:
        txt = getattr(item, "text", None)
        if txt:
            try:
                return json.loads(txt)
            except json.JSONDecodeError:
                return txt
    return {}


async def run_smoke(url: str) -> dict[str, Any]:
    async with (
        streamablehttp_client(url) as (read_stream, write_stream, get_session_id),
        ClientSession(read_stream, write_stream) as session,
    ):
            init = await session.initialize()
            session_id = get_session_id() or ""
            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]

            agent_res = await session.call_tool("run_agent_test", {"agent": "login_agent", "scenario_id": "S1"})
            mem_res = await session.call_tool(
                "search_case_memory",
                {"account": "acct_0001", "query": "failed login password reset"},
            )
            res_list = await session.list_resources()
            resource_uris = [str(r.uri) for r in res_list.resources]
            bench_read = await session.read_resource("watchtower://benchmark/summary")
            prompt_res = await session.get_prompt("explain_takeover_playbook", {"account": "acct_0001"})
            return {
                "ok": True,
                "url": url,
                "mcp_session_id": session_id,
                "server_name": init.serverInfo.name if init.serverInfo else "unknown",
                "server_version": init.serverInfo.version if init.serverInfo else "unknown",
                "protocol_version": init.protocolVersion,
                "tools": tool_names,
                "resources": resource_uris,
                "benchmark_resource_bytes": len(str(bench_read)),
                "prompt_messages": len(prompt_res.messages),
                "run_agent_test": _extract_json(agent_res),
                "search_case_memory": _extract_json(mem_res),
            }


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test Watchtower MCP Server via ClientSession.")
    parser.add_argument("--url", default="", help="Existing MCP streamable HTTP URL")
    parser.add_argument("--port", type=int, default=8769, help="Port when spawning local subprocess")
    args = parser.parse_args()

    proc: subprocess.Popen[bytes] | None = None
    url = args.url
    try:
        if not url:
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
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
                    str(args.port),
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            url = f"http://127.0.0.1:{args.port}/mcp"
            _wait_for_port(url)

        out = asyncio.run(run_smoke(url))
        print(json.dumps(out, indent=2))
        assert out["tools"], "Expected non-empty MCP tools list"
        assert "run_agent_test" in out["tools"]
        assert "search_case_memory" in out["tools"]
        assert out["mcp_session_id"], "Expected server-issued mcp_session_id"
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
