#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "== 1/12 ruff";               .venv/bin/ruff check src tests
echo "== 2/12 schema+unit";        .venv/bin/python -m watchtower.db init
                                   .venv/bin/python -m pytest -q
echo "== 3/12 determinism";        .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/a >/dev/null
                                   .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/b >/dev/null
                                   diff <(sha256sum /tmp/a/events_7.jsonl | cut -d' ' -f1) \
                                        <(sha256sum /tmp/b/events_7.jsonl | cut -d' ' -f1)
echo "== 4/12 scenarios";          .venv/bin/python -m watchtower.scenarios --all
echo "== 5/12 benchmark(quick)";   .venv/bin/python -m watchtower.harness.report --quick --out out/
echo "== 6/12 docs-integrity";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_no_pii.py
echo "== 7/12 replay build";       .venv/bin/python -m watchtower.replay.build --seed 7
echo "== 8/12 e2e+matrix+axe+lighthouse"
                                   (cd e2e && npm ci --silent && npx playwright install chromium --with-deps
                                    && npx playwright test && npm run test:matrix)
                                   npx --yes @lhci/cli autorun
echo "== 9/12 sessions(quick)";    .venv/bin/python -m watchtower.harness.sessions --seeds quick --out out/sessions/
echo "== 10/12 temporal-docs";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_temporal_docs.py
echo "== 11/12 selflearning smoke (cloud-optional)"
                                   set +e
                                   .venv/bin/python -m scripts.selflearning_smoke --out out/selflearning/smoke.json
                                   sl_rc=$?
                                   set -e
                                   if [ "$sl_rc" -eq 3 ]; then echo "SKIPPED (no cloud credentials)"; elif [ "$sl_rc" -ne 0 ]; then exit "$sl_rc"; fi
echo "== 12/12 bandit (HIGH=0 gate)"; .venv/bin/bandit -r src -q -lll
echo "VERIFY_ALL_OK"
