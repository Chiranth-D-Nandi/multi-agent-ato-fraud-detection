"""Tests for Feature A: Meko self-learning local honesty stub & smoke fixture schema."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import REPO_ROOT


def test_local_selflearning_returns_unavailable(tmp_path: Path) -> None:
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("signals")

    st = adapter.selflearning_status(dp)
    assert st["available"] is False
    assert "Meko Cloud" in st["reason"]

    ql = adapter.selflearning_query_log(dp)
    assert isinstance(ql, list) and ql[0]["available"] is False

    sf = adapter.selflearning_shortfalls(dp)
    assert isinstance(sf, list) and sf[0]["available"] is False

    vf = adapter.selflearning_verify(dp, prompt="test prompt")
    assert vf["available"] is False
    adapter.close()


def test_smoke_fixture_schema_and_offline_exit_3() -> None:
    fix = json.loads((REPO_ROOT / "tests" / "fixtures" / "selflearning_smoke_fixture.json").read_text(encoding="utf-8"))
    for key in ("status", "ran_at", "calls", "context_search_hits", "shortfalls", "verify", "observations"):
        assert key in fix
    assert isinstance(fix["observations"]["context_search_returns_promoted"], bool)

    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.selflearning_smoke"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 3
    assert "skipped" in proc.stdout
