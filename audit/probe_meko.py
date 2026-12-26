"""Read-only probe listing live Meko MCP tool names and parameter schemas."""
import json
import os

import httpx

hdr = {
    "Authorization": "Bearer " + os.environ["MEKO_API_KEY"],
    "User-Agent": "ato-watchtower/1.0",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
r = httpx.post(
    "https://mcp.mekodata.ai/mcp",
    headers=hdr,
    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    timeout=20,
)
print("STATUS:", r.status_code, "CT:", r.headers.get("content-type"))
for line in r.text.splitlines():
    if line.startswith("data: "):
        obj = json.loads(line[6:])
        for t in obj.get("result", {}).get("tools", []):
            props = list(t.get("inputSchema", {}).get("properties", {}).keys())
            req = list(t.get("inputSchema", {}).get("required", []))
            print(f"{t['name']} | req={req} | props={props}")
