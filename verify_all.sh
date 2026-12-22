#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "== 1/10 ruff";               .venv/bin/ruff check src tests
echo "== 2/10 schema+unit";        .venv/bin/python -m watchtower.db init
                                   .venv/bin/python -m pytest -q
echo "== 3/10 determinism";        .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/a >/dev/null
                                   .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/b >/dev/null
                                   diff <(sha256sum /tmp/a/events_7.jsonl | cut -d' ' -f1) \
                                        <(sha256sum /tmp/b/events_7.jsonl | cut -d' ' -f1)
echo "== 4/10 scenarios";          .venv/bin/python -m watchtower.scenarios --all
echo "== 5/10 benchmark(quick)";   .venv/bin/python -m watchtower.harness.report --quick --out out/
echo "== 6/10 docs-integrity";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_no_pii.py
echo "== 7/10 replay build";       .venv/bin/python -m watchtower.replay.build --seed 7
echo "== 8/10 e2e+axe+lighthouse"
                                   (cd e2e && npm ci --silent && npx playwright install chromium --with-deps
                                    && npx playwright test)
                                   npx --yes @lhci/cli autorun
echo "== 9/10 sessions(quick)";    .venv/bin/python -m watchtower.harness.sessions --seeds quick --out out/sessions/
echo "== 10/10 temporal-docs";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_temporal_docs.py
echo "VERIFY_ALL_OK"
