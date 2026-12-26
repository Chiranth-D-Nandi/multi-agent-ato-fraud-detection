import json
import os

import httpx

hdr = {
    "Authorization": "Bearer " + os.environ["MEKO_API_KEY"],
    "User-Agent": "ato-watchtower/1.0",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

def call(name, args):
    r = httpx.post(
        "https://mcp.mekodata.ai/mcp",
        headers=hdr,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
        timeout=20,
    )
    for line in r.text.splitlines():
        if line.startswith("data: "):
            obj = json.loads(line[6:])
            return obj.get("result", {}).get("content", [{}])[0].get("text", "")[:800]
    return r.text[:800]

print("datapack_search:", call("datapack_search", {"conversation_id": "init"}))
print("datapack_search(empty):", call("datapack_search", {}))
print("project_list(empty):", call("project_list", {}))
print("selflearning_status(empty):", call("selflearning_status", {}))
