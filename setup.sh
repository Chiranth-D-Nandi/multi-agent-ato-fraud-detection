#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

docker compose up -d postgres
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m watchtower.db init
.venv/bin/python -m watchtower.generator.events --seed 7 --out data/
.venv/bin/python -m watchtower.scenarios --all
.venv/bin/python -m watchtower.replay.build --seed 7
echo "SETUP_OK"
