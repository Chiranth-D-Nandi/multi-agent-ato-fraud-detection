# Meko Usage Matrix (7 Primitives)

| Primitive | Tool / Method Called | Implementation File | Test Proving It | Screenshot |
|---|---|---|---|---|
| **Collective Memory** | `memory_add`, `memory_search` | `src/watchtower/egap.py`, `src/watchtower/adapters/local_meko.py` | `tests/test_smoke_adapter.py`, `tests/test_egap.py` | [memory.png](screenshots/memory.png) |
| **Hybrid Retrieval** | `memory_search(hybrid=True)` (BM25 + hashed BoW cosine + Q6 SQL authority) | `src/watchtower/adapters/local_meko.py`, `src/watchtower/bpv.py` | `tests/test_regression_548.py` | [learning.png](screenshots/learning.png) |
| **Knowledge Base** | `kb_add_doc` (Markdown only), `kb_search` | `docs/playbooks/*.md`, `src/watchtower/adapters/local_meko.py` | `tests/test_smoke_adapter.py::test_kb_rejects_non_markdown` | [architecture.png](screenshots/architecture.png) |
| **Decision Traces** | `trace_emit`, `artifact_put` + SQL `lineage` | `src/watchtower/pipeline.py`, `src/watchtower/lineage.py` | `tests/test_scenarios.py` | [traces.png](screenshots/traces.png) |
| **Separate Datapacks** | `datapack_create("signals")`, `datapack_create("patterns")`, `check_access` | `src/watchtower/access.py` | `tests/test_access.py` | [architecture.png](screenshots/architecture.png) |
| **Conversations (Layer-0)** | `conversation_create`, `conversation_add_message`, `conversation_get` (RAW check) | `src/watchtower/pipeline.py` | `tests/test_smoke_adapter.py::test_local_adapter_round_trip` | [replay.png](screenshots/replay.png) |
| **Postgres-in-Context** | Named velocity & bitemporal queries `Q1`–`Q8` | `sql/schema.sql`, `sql/queries/*.sql`, `src/watchtower/db.py`, `src/watchtower/rings.py` | `tests/test_schema.py`, `tests/test_bpv.py`, `tests/test_rings.py` | [benchmark.png](screenshots/benchmark.png) |
| **Self-Learning (Cloud)** | `selflearning_status`, `selflearning_query_log`, `selflearning_shortfalls`, `selflearning_verify` | `src/watchtower/adapters/cloud_meko.py`, `scripts/selflearning_smoke.py` | `tests/test_selflearning_stub.py` | Live 2026-12-26 (`out/selflearning/smoke.json`): 10/10 HTTP 200 (`274–1422 ms`); `context_search_returns_promoted: false`; `selflearning_status` requires `conversation_id` |

## Platform Semantics & Workarounds
- **Issue #548 (stale/keyword-only index on promoted memories):** Defense-in-depth `bpv.filter_search_hits` cross-checks both `[P:...]` text header and SQL Q6.
- **Issue #588 (stale search results):** Monotonically increasing `memory_seq` tie-break ensures newly added memories appear on first search.
- **Issue #587 (usage counters stay 0):** Independent append-only `QuotaLedger` (`data/quota_ledger.jsonl`) counts every outbound adapter call from call #1.
- **Issues #576/#577/#538 (PDF/JSON/XML KB bugs):** `kb_add_doc` rejects any non-Markdown file with `UnsupportedFormat`.
- **`meko-skills` #17 (conversation durability):** Read-after-write `conversation_get` check after every write; checkpoint state mirrored in SQL `checkpoints`.
- **v2.1.0 schema (no `scope` arg):** `CloudMekoAdapter` enforces `strip_forbidden_scope` on all outbound payloads and always passes `datapack_id`.
- **One-way promotion:** `memory_promote` is irreversible in Meko; supersession is modeled in SQL (`valid_to`/`superseded_by`) + text header.
- **MCP Client Walkthrough:** see [MCP-CLIENT.md](MCP-CLIENT.md) and redacted config [examples/mcp-client-config.json](examples/mcp-client-config.json).
