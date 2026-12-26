# Meko Setup: Primary Cloud Path & Local Dev Fallback

> **Primary integration target:** Meko Cloud MCP (`https://mcp.mekodata.ai/mcp`) via `src/watchtower/adapters/cloud_meko.py`.  
> **Local offline fallback (`MEKO_MODE=local`):** Dev/CI/offline reproducibility only (`LocalMekoAdapter`, SQLite FTS5 + deterministic BoW cosine). Never misrepresented as cloud Meko.

## Required Environment Variables

See `.env.example` for the verbatim contract. Never commit real credentials.

```bash
MEKO_MODE=cloud                              # cloud | local (dev/CI fallback)
MEKO_API_KEY=<your-meko-api-key>             # bearer token from Meko portal (Authorization: Bearer)
MEKO_MCP_URL=https://mcp.mekodata.ai/mcp     # MCP Streamable HTTP / SSE endpoint
MEKO_DATAPACK_SIGNALS_ID=<uuid>              # signals datapack UUID (channel agents read/write)
MEKO_DATAPACK_PATTERNS_ID=<uuid>             # patterns datapack UUID (Lead Investigator / gate write only)
LLM_MODE=off                                 # NullLLM default: no LLM in decision control flow
```

## Two-Datapack Governance Topology

| Datapack | Purpose | Authorized Roles |
|---|---|---|
| `signals` | Layer-1 EGAP-verified signals (`LOGIN_ANOMALY`, `DEVICE_ANOMALY`, `GEO_ANOMALY`, `SUPPORT_RISK`, `TXN_ANOMALY`) | `login_agent`, `device_agent`, `support_agent`, `transaction_agent`, `lead_investigator` |
| `patterns` | Promoted attack patterns with BPV headers (`[P:id] [valid_from=...] [valid_to=...\|open]`) | `lead_investigator` / `gate` write only (`billing_agent` denied in `access.py`) |

## Cloud Setup & Verification

1. Create two datapacks in the Meko portal (`signals`, `patterns`) and record their UUIDs in `MEKO_DATAPACK_SIGNALS_ID` and `MEKO_DATAPACK_PATTERNS_ID`.
2. Export `MEKO_MODE=cloud` and `MEKO_API_KEY` in your shell (never commit to `.env`).
3. Bootstrap / smoke-test:
   ```bash
   PYTHONPATH=src python -m scripts.selflearning_smoke --out out/selflearning/smoke.json
   ```
   - Every outbound cloud call is logged independently by `QuotaLedger` (`src/watchtower/quota.py`) from call #1.
   - `strip_forbidden_scope()` prevents sending forbidden `scope` fields on MCP payloads.

## Observed Cloud Status (resolved 2026-12-26)

- **Datapacks Provisioned (2026-12-26, HTTP 201):** Both datapacks were created unfiled in the Meko Cloud dashboard (`https://cloud.mekodata.ai/datapacks`):
  - `signals`: `66634d44-1a5b-4d54-a5e5-6267af4c7a9d`
  - `patterns`: `aa8fc988-48d9-4885-8d60-5bcdeddd6fff`
- **Live MCP Smoke Run (`out/selflearning/smoke.json`, 2026-12-26):** After adding `Accept: application/json, text/event-stream` and SSE parsing to `src/watchtower/adapters/cloud_meko.py` (fixing `406 Not Acceptable`), all **10 of 10** outbound MCP calls returned HTTP 200 (`274 ms` to `1422 ms`):
  - `memory_add_signal` (`1168.8 ms`), `memory_add_pattern` (`1238.4 ms`), `memory_add_playbook` (`1169.5 ms`) succeeded.
  - `memory_search` x3 (`1203.8 ms`, `1280.7 ms`, `1070.5 ms`) returned `0` hits (`context_search_returns_promoted: false`), empirically confirming why Watchtower keeps `bpv.filter_search_hits` + SQL Q6 as defense in depth.
  - `selflearning_status` (`1422.4 ms`) returned `conversation_id_required`; `selflearning_verify` (`279.6 ms`) returned a FastMCP validation error (`prompt` unexpected keyword argument) documenting the exact live parameter contract.
  - `selflearning_query_log` (`274.3 ms`) and `selflearning_shortfalls` (`292.2 ms`) succeeded.
- **Historical Blocker (2026-12-22 to 2026-12-23):** Prior attempts returned `INTERNAL_ERROR` via MCP and `HTTP 500` via dashboard (`out/selflearning/dashboard_create_attempt_2026-12-23.json`). Both cleared on 2026-12-26.
- **Local Dev Fallback:** All automated tests, benchmarks, and GitHub Pages static replay continue to run cleanly with `MEKO_MODE=local` and `LLM_MODE=off` so judges can reproduce every result offline with zero credentials.
