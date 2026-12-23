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

## Observed Cloud Status (2026-12-22, re-checked 2026-12-23)

- **Reachable & Authenticated:** `HTTP 200 text/event-stream` SSE handshake to `https://mcp.mekodata.ai/mcp` verified (`out/selflearning/smoke.json`), with live tool schemas recorded.
- **Documented Blocker (reproduced on MCP and Dashboard):**
  - **2026-12-22 (MCP):** On a fresh empty account (`datapack_list -> []`), `datapack_create` returned server-side `INTERNAL_ERROR`.
  - **2026-12-23 (Web Dashboard):** Navigating to `https://cloud.mekodata.ai/datapacks` showed `0` datapacks (`GET /api/v1/datapacks` -> HTTP 200 `{"data":[]}`). Attempting to create both `signals` and `patterns` at `https://cloud.mekodata.ai/datapacks/new/configure` returned **HTTP 500** (`"Could not create the datapack. Please try again."`, recorded in `out/selflearning/dashboard_create_attempt_2026-12-23.json`).
  - Until datapack UUIDs can be provisioned in the Meko portal and supplied via `MEKO_DATAPACK_SIGNALS_ID` / `MEKO_DATAPACK_PATTERNS_ID`, `selflearning_verify` and `#548` (`context_search_returns_promoted`) remain **`TBD-MEASURED`**.
- **Exact Dashboard Clicks (when Meko server-side creation recovers):**
  1. Sign in at `https://cloud.mekodata.ai/signin`.
  2. Click **Datapacks** in the left sidebar (`https://cloud.mekodata.ai/datapacks`).
  3. Click **Add datapack** -> enter name `signals` -> click **Create** (leave Project/Folder unset for unfiled). Copy its UUID into `MEKO_DATAPACK_SIGNALS_ID`.
  4. Repeat for `patterns` and copy its UUID into `MEKO_DATAPACK_PATTERNS_ID`.
  5. Re-run `PYTHONPATH=src python -m scripts.selflearning_smoke --out out/selflearning/smoke.json` with `MEKO_MODE=cloud` and `MEKO_API_KEY` set in your shell.
- **Local Dev Fallback:** All automated tests, benchmarks, and GitHub Pages static replay run cleanly with `MEKO_MODE=local` and `LLM_MODE=off` so judges can reproduce every result offline with zero credentials.
