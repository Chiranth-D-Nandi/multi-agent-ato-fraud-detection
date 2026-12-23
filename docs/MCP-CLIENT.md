# MCP Client Walkthrough

This walkthrough shows how to connect a standard MCP client (Claude Desktop or Claude Code) to Meko's Streamable HTTP endpoint (`https://mcp.mekodata.ai/mcp`) using ATO Watchtower's two-datapack context (`signals` and `patterns`).

> **Honesty notice:** Because Meko Cloud datapack creation returned server-side errors on 2026-12-22 (`INTERNAL_ERROR` via MCP) and 2026-12-23 (`HTTP 500` via dashboard `POST /api/v1/datapacks`, see [MEKO-SETUP.md](MEKO-SETUP.md) and `out/selflearning/dashboard_create_attempt_2026-12-23.json`), the sample query transcript below was **recorded against the local adapter (`MEKO_MODE=local`) and smoke artifacts**, not against a live cloud datapack.

## 1. Redacted Client Configuration

Copy [docs/examples/mcp-client-config.json](examples/mcp-client-config.json) into your MCP client settings and replace the placeholders locally. Never commit real keys or UUIDs.

```json
{
  "mcpServers": {
    "meko-ato-watchtower": {
      "type": "http",
      "url": "https://mcp.mekodata.ai/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_MEKO_API_KEY>"
      },
      "env": {
        "MEKO_DATAPACK_SIGNALS_ID": "<SIGNALS_DATAPACK_UUID>",
        "MEKO_DATAPACK_PATTERNS_ID": "<PATTERNS_DATAPACK_UUID>",
        "LLM_MODE": "off"
      }
    }
  }
}
```

Where to paste it:
- **Claude Code:** `.mcp.json` in your local project root (add to `.gitignore` if populated with secrets).
- **Claude Desktop:** `claude_desktop_config.json` in your OS user config directory.

## 2. Two-Datapack Context

| Datapack | Env Variable | Role Policy |
|---|---|---|
| `signals` | `MEKO_DATAPACK_SIGNALS_ID` | Channel agents (`login_agent`, `device_agent`, `support_agent`, `transaction_agent`) read/write EGAP-verified clues |
| `patterns` | `MEKO_DATAPACK_PATTERNS_ID` | `lead_investigator` / gate write only (`billing_agent` denied in `src/watchtower/access.py`) |

## 3. Recorded Transcript (Local Adapter / Smoke Session)

**Surface:** `LocalMekoAdapter` (`MEKO_MODE=local`, `LLM_MODE=off`, seed 7 scenario artifact `dist/data/replay.json`)  
**API key:** `[REDACTED]` (none required offline)

### Question 1: Why was `billing_agent` denied access to `patterns`?

```text
User: Explain decision dec_C_s5_01 from Watchtower memory.

Grounded response (from dist/data/replay.json -> S5 -> dec_C_s5_01):
- action: DENY
- trace_id: trc_s5_artifact_get
- artifact_id: card_s5_deny
- summary: "We DENIED billing_agent access to patterns datapack, access is datapack-scoped by role."
- claim: "billing_agent has no role on the patterns datapack: access is datapack-scoped because Meko shares conversations with everyone inside a datapack (documented platform behavior)."
```

### Question 2: Why did Watchtower block the password reset on `acct_0001`?

```text
User: Explain decision dec_C_7_00220 from shared memory.

Grounded response (from dist/data/replay.json -> S1 -> dec_C_7_00220):
- action: BLOCK
- event_type: password_reset_request (channel: support, seq: 220)
- summary: "We BLOCK because composite risk across 3 distinct agents (device, login, support), 14 pieces of evidence support this."
- claims:
  1. "Decision: BLOCK on password_reset_request for acct_0001."
  2. "Correlated agents: device_agent, login_agent, support_agent."
  3. "Signal kinds: DEVICE_ANOMALY, LOGIN_ANOMALY, SUPPORT_RISK."
```

## 4. Live Cloud Verification Status

- `out/selflearning/smoke.json` confirms the authenticated SSE handshake (`HTTP 200 text/event-stream`) to `https://mcp.mekodata.ai/mcp` succeeds.
- `datapack_list` returned `[]` on the empty account.
- Once Meko Cloud datapack creation succeeds in the portal, replace the placeholders above, run `PYTHONPATH=src python -m scripts.selflearning_smoke --out out/selflearning/smoke.json`, and re-record Section 3 against live cloud datapacks.
