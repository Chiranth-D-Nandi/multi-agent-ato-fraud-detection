# MCP Server & Client Walkthrough

ATO Watchtower ships a real **FastMCP** server (`src/watchtower/mcp_server.py`) backed by the exact same specialist agents, SQL store, Meko memory adapter, and LLM explainer used by the Control Room.

## 1. 3-Command Local Server Start & Smoke Test

```bash
pip install -r requirements.txt
python -m watchtower.mcp_server --transport streamable-http --host 127.0.0.1 --port 8765
python scripts/mcp_smoke.py --url http://127.0.0.1:8765/mcp
```

Or run `python scripts/mcp_smoke.py` directly (spawns a temporary subprocess, connects via the official `mcp` Python SDK `ClientSession`, performs `initialize`, lists all 8 tools, invokes `run_agent_test` and `search_case_memory`, and prints the server-issued `mcp_session_id` and returned memory IDs).

## 2. Connect Claude Code or Cursor

Working stdio client configs are committed at `.mcp.json` (Claude Code) and `.cursor/mcp.json` (Cursor):

```json
{
  "mcpServers": {
    "ato-watchtower": {
      "command": "python",
      "args": ["-m", "watchtower.mcp_server"],
      "env": {
        "PYTHONPATH": "src",
        "LLM_MODE": "on",
        "MEKO_MODE": "cloud"
      }
    }
  }
}
```

## 3. Exposed Tools (8)

| Tool | Purpose |
|---|---|
| `list_agents` | Registry built from the 5 real agent classes, channels, checks, and live stats |
| `run_agent_test(agent, scenario_id)` | Runs one specialist's `on_event` (or Lead Investigator `adjudicate`) on real SQL rows |
| `search_case_memory(account, query, top_k)` | Real read via Meko Cloud MCP (with `conversation_id`) or local Meko store |
| `get_decision(decision_id)` | Fetches trace or live decision record |
| `explain_decision(decision_id)` | Calls the real OpenAI-compatible LLM explainer (verdict fixed) |
| `run_demo_beat(beat)` | Executes `normal`, `sim_swap`, `poison`, `leak`, `wipe`, or `restore` |
| `forget_account(account)` | Clears shared memory context for one account |
| `restore_account(account)` | Restores shared memory context for one account |

## 4. Required Environment Variables (Real LLM & Cloud Meko)

Set these locally or in Render env (never commit literal keys):

| Variable | Purpose |
|---|---|
| `LLM_MODE` | Set to `on` to enable live HTTPS LLM calls |
| `LLM_API_KEY` | OpenAI-compatible provider key |
| `LLM_MODEL` | Model identifier (for example `gpt-4o-mini`) |
| `LLM_BASE_URL` | Optional OpenAI-compatible base URL (defaults to `https://api.openai.com/v1`) |
| `MEKO_MODE` | `cloud` to connect to `https://mcp.mekodata.ai/mcp` |
| `MEKO_API_KEY` | Meko Cloud API key |
| `MEKO_DATAPACK_SIGNALS_ID` | Signals datapack UUID |
| `MEKO_DATAPACK_PATTERNS_ID` | Patterns datapack UUID |
