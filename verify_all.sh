#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "== 1/11 ruff";               .venv/bin/ruff check src tests
echo "== 2/11 schema+unit";        .venv/bin/python -m watchtower.db init
                                   .venv/bin/python -m pytest -q
echo "== 3/11 determinism";        .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/a >/dev/null
                                   .venv/bin/python -m watchtower.generator.events --seed 7 --out /tmp/b >/dev/null
                                   diff <(sha256sum /tmp/a/events_7.jsonl | cut -d' ' -f1) \
                                        <(sha256sum /tmp/b/events_7.jsonl | cut -d' ' -f1)
echo "== 4/11 scenarios";          .venv/bin/python -m watchtower.scenarios --all
echo "== 5/11 benchmark(quick)";   .venv/bin/python -m watchtower.harness.report --quick --out out/
echo "== 6/11 docs-integrity";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_no_pii.py
echo "== 7/11 replay build";       .venv/bin/python -m watchtower.replay.build --seed 7
echo "== 8/11 e2e+matrix+axe+lighthouse"
                                   (cd e2e && npm ci --silent && npx playwright install chromium --with-deps
                                    && npx playwright test && npm run test:matrix)
                                   npx --yes @lhci/cli autorun
echo "== 9/11 sessions(quick)";    .venv/bin/python -m watchtower.harness.sessions --seeds quick --out out/sessions/
echo "== 10/11 temporal-docs";     .venv/bin/python -m pytest -q tests/test_docs_match_metrics.py tests/test_temporal_docs.py
echo "== 11/11 selflearning smoke (cloud-optional)"
                                   set +e
                                   .venv/bin/python -m scripts.selflearning_smoke --out out/selflearning/smoke.json
                                   sl_rc=$?
                                   set -e
                                   if [ "$sl_rc" -eq 3 ]; then echo "SKIPPED (no cloud credentials)"; elif [ "$sl_rc" -ne 0 ]; then exit "$sl_rc"; fi
echo "VERIFY_ALL_OK"
