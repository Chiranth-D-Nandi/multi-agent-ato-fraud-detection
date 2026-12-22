# AGENTS.md — ATO Watchtower Orientation

## Quick Commands
- Init DB schema: `python -m watchtower.db init`
- Generate stream: `python -m watchtower.generator.events --seed 7 --out data/`
- Run scenarios S1–S6: `python -m watchtower.scenarios --all`
- Run benchmark (quick/full): `python -m watchtower.harness.report --quick --out out/` (or `--seeds full`)
- Build static replay: `python -m watchtower.replay.build --seed 7`
- Run control room: `uvicorn watchtower.web.main:app --host 0.0.0.0 --port 8000`
- Run unit tests: `pytest -q`
- Lint: `ruff check src tests`

## Fixed Contracts
- **No LLM in control flow:** `LLM_MODE=off` (default) uses `NullLLM`.
- **Two datapacks:** `signals` (channel agents read/write) vs `patterns` (Lead Investigator / gate write only; `billing_agent` denied).
- **EGAP gate:** Every memory write to `signals` passes 7 checks in `src/watchtower/egap.py`.
- **Canonical SQL:** `sql/schema.sql` and `sql/queries/q1..q6*.sql` (PostgreSQL 16).
- **Honesty:** Never hand-edit benchmark numbers in docs; regenerate via `harness/report.py` and verify with `tests/test_docs_match_metrics.py`.
