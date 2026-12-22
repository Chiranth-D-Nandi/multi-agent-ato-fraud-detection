"""Tests for the independent quota ledger (issue #587)."""

from __future__ import annotations

from pathlib import Path

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.quota import QuotaLedger


def test_quota_ledger_records_every_call(tmp_path: Path) -> None:
    ledger = QuotaLedger(tmp_path / "quota_ledger.jsonl", mode="local", run_key="test")
    adapter = LocalMekoAdapter(tmp_path / "local", quota=ledger)
    dp = adapter.datapack_create("signals")
    adapter.memory_add(dp, "test signal", kind="LOGIN_ANOMALY", tags=["a"], evidence=["evt_7_00001"])
    adapter.memory_search(dp, "test")
    summary = ledger.summarize()
    assert summary["total_calls"] == 3
    assert summary["by_op"]["datapack_create"] == 1
    assert summary["by_op"]["memory_add"] == 1
    assert summary["by_op"]["memory_search"] == 1
    assert summary["by_mode"]["local"] == 3
    adapter.close()
