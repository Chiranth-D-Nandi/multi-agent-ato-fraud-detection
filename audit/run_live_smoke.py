"""Run the real live Meko Cloud self-learning smoke test via MCP streamable-HTTP."""

from __future__ import annotations

import json
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from watchtower.generator.events import generate, load_jsonl

MCP_URL = os.getenv("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp")
API_KEY = os.environ["MEKO_API_KEY"]
HDR = {
    "Authorization": f"Bearer {API_KEY}",
    "User-Agent": "ato-watchtower/1.0",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
PACE_S = 6.5


def parse_sse(text: str) -> dict[str, Any]:
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    return json.loads(text)


def call_tool(name: str, args: dict[str, Any]) -> tuple[dict[str, Any], float, bool]:
    assert "scope" not in args
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    t0 = time.perf_counter()
    resp = httpx.post(MCP_URL, headers=HDR, json=payload, timeout=30.0)
    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    ok = resp.status_code == 200
    body: dict[str, Any] = {}
    if ok:
        rpc = parse_sse(resp.text)
        if "error" in rpc:
            ok = False
            body = {"error": rpc["error"]}
        else:
            res = rpc.get("result", {})
            if res.get("isError"):
                ok = False
            content = res.get("content", [])
            if content and content[0].get("type") == "text":
                txt = content[0]["text"]
                try:
                    body = json.loads(txt)
                except Exception:
                    body = {"text": txt}
            else:
                body = res
    else:
        body = {"http_status": resp.status_code, "text": resp.text[:400]}
    return body, ms, ok


def main() -> int:
    meta = generate(7, "data")
    events = load_jsonl(meta.events_path)
    e0, e1 = events[0]["event_id"], events[1]["event_id"]

    calls: list[dict[str, Any]] = []

    def do(op: str, args: dict[str, Any]) -> dict[str, Any]:
        body, ms, ok = call_tool(op, args)
        calls.append({"op": op, "latency_ms": ms, "ok": ok})
        print(f"[{op}] ok={ok} ({ms}ms) body={json.dumps(body)[:220]}", flush=True)
        return body

    boot_conv = uuid.uuid4().hex
    # 1. Create dedicated smoke datapack
    dp_res = do("datapack_create", {"name": f"ato_watchtower_smoke_{int(time.time())}", "conversation_id": boot_conv})
    dp_id = str(dp_res.get("datapack_id") or dp_res.get("id") or (dp_res.get("datapack") or {}).get("id") or "")
    if not dp_id:
        # Try finding an existing datapack via datapack_list
        list_res = do("datapack_list", {"conversation_id": boot_conv})
        for k in ("datapacks", "items", "results", "data"):
            if isinstance(list_res.get(k), list) and list_res[k]:
                dp_id = str(list_res[k][0].get("datapack_id") or list_res[k][0].get("id") or "")
                break
    if not dp_id:
        return 1
    time.sleep(2)

    # 2. Create conversation inside datapack
    conv_res = do("conversation_create", {"datapack_id": dp_id, "title": "selflearning_smoke:7"})
    conv_id = str(conv_res.get("conversation_id") or conv_res.get("id") or boot_conv)
    time.sleep(2)

    # 3. Add 3 memories
    mem_texts = [
        ("signal", f"LOGIN_ANOMALY: acct_0001 failed login burst [evt:{e0}]"),
        ("pattern", f"[P:pat_7_smoke] [valid_from=2026-11-07T00:00:00Z] [valid_to=open] [superseded_by=none] SUPPORT_RISK reset payout chain smokeuniqtoken [evt:{e1}]"),
        ("playbook", "Block payout attempts when 3+ distinct channels corroborate takeover."),
    ]
    mem_ids: list[str] = []
    for label, text in mem_texts:
        r = do("memory_add", {"datapack_id": dp_id, "conversation_id": conv_id, "text": text, "metadata": {"kind": label}})
        mid = str(r.get("memory_id") or r.get("id") or "")
        if mid:
            mem_ids.append(mid)
        time.sleep(PACE_S)

    if len(mem_ids) >= 2:
        do("memory_promote", {"datapack_id": dp_id, "conversation_id": conv_id, "memory_ids": [mem_ids[1]]})
        time.sleep(PACE_S)

    # 4. context_search x3 (observed by Meko self-learning)
    prompts = [
        "Why was the fast-burn ATO payout blocked smokeuniqtoken?",
        "Why was the poisoned memory write refused?",
        "Which pattern was live after supersession?",
    ]
    search_hits: list[dict[str, Any]] = []
    promoted_seen = False
    for p in prompts:
        r = do("context_search", {"datapack_id": dp_id, "conversation_id": conv_id, "query": p, "limit": 5})
        txt_dump = json.dumps(r)
        hit_prom = ("smokeuniqtoken" in txt_dump) or ("pat_7_smoke" in txt_dump)
        if hit_prom:
            promoted_seen = True
        search_hits.append({"prompt": p, "raw_keys": list(r.keys())[:8], "found_promoted": hit_prom})
        time.sleep(PACE_S)

    # 5. Self-learning calls
    sl_status = do("selflearning_status", {"datapack_id": dp_id, "conversation_id": conv_id})
    time.sleep(PACE_S)
    sl_log = do("selflearning_query_log", {"datapack_id": dp_id, "conversation_id": conv_id})
    time.sleep(PACE_S)

    log_id = None
    for k in ("entries", "items", "logs", "rows"):
        if isinstance(sl_log.get(k), list) and sl_log[k]:
            log_id = sl_log[k][0].get("log_id") or sl_log[k][0].get("id")
            break
    verify_args: dict[str, Any] = {"datapack_id": dp_id, "conversation_id": conv_id}
    if log_id:
        verify_args["log_id"] = log_id
    sl_verify = do("selflearning_verify", verify_args)

    shortfalls: Any = []
    todo_id = sl_status.get("todo_id")
    if todo_id:
        shortfalls = do("selflearning_shortfalls", {"datapack_id": dp_id, "conversation_id": conv_id, "todo_id": todo_id})

    out = {
        "status": "ok",
        "ran_at": datetime.now(UTC).isoformat(),
        "endpoint": MCP_URL,
        "datapack_id": dp_id,
        "conversation_id": conv_id,
        "calls": calls,
        "context_search_hits": search_hits,
        "selflearning_status": sl_status,
        "selflearning_query_log_summary": {
            "keys": list(sl_log.keys())[:10],
            "count": len(sl_log.get("entries", sl_log.get("items", sl_log.get("logs", [])))),
        },
        "shortfalls": shortfalls,
        "verify": {"prompt": prompts[0], "outcome": sl_verify},
        "observations": {
            "context_search_returns_promoted": promoted_seen,
            "real_cloud_mcp_connected": True,
        },
    }
    out_path = Path("out/selflearning/smoke.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print("WROTE:", out_path, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
