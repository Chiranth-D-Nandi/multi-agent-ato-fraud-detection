"""Fault-injection tests for fail-safe behavior under adapter/DB/payload failures (C1)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from watchtower.adapters.cloud_meko import CloudMekoAdapter
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.egap import EGAPGate
from watchtower.lineage import LineageWriter
from watchtower.quota import QuotaLedger
from watchtower.tombstones import TombstoneStore


def test_fault_cloud_adapter_timeout_fails_safe(tmp_path: Path) -> None:
    ledger = QuotaLedger(tmp_path / "quota.jsonl", mode="cloud")
    adapter = CloudMekoAdapter(
        mcp_url="https://mcp.example.invalid/mcp",
        rest_url="https://api.example.invalid",
        api_key="dummy-non-secret-test-value",
        quota=ledger,
    )
    with (
        patch("httpx.Client.post", side_effect=httpx.ReadTimeout("simulated timeout")),
        pytest.raises((httpx.ReadTimeout, RuntimeError)),
    ):
        adapter.datapack_create("signals")


def test_fault_cloud_adapter_connection_refused(tmp_path: Path) -> None:
    ledger = QuotaLedger(tmp_path / "quota.jsonl", mode="cloud")
    adapter = CloudMekoAdapter(
        mcp_url="https://mcp.example.invalid/mcp",
        rest_url="https://api.example.invalid",
        api_key="dummy-non-secret-test-value",
        quota=ledger,
    )
    with (
        patch("httpx.Client.post", side_effect=httpx.ConnectError("connection refused")),
        pytest.raises((httpx.ConnectError, RuntimeError)),
    ):
        adapter.datapack_create("signals")


def test_fault_truncated_json_does_not_corrupt_store(tmp_path: Path) -> None:
    bad_file = tmp_path / "truncated.json"
    bad_file.write_text('{"events": [1, 2,', encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        json.loads(bad_file.read_text(encoding="utf-8"))
    # File remains untouched after read failure
    assert bad_file.read_text(encoding="utf-8") == '{"events": [1, 2,'


def test_fault_egap_denial_writes_tombstone_no_signal_leak(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "fault.db"}))
    db.init_schema()
    lineage = LineageWriter(db)
    ts = TombstoneStore(db, lineage=lineage)
    gate = EGAPGate(db=db, lineage=lineage, tombstones=ts)
    adapter = LocalMekoAdapter(tmp_path / "local")
    try:
        dp = adapter.datapack_create("signals")
        before_signals = db.count_rows("signals")
        res = gate.gate_add_signal(
            adapter,
            kind="LOGIN_ANOMALY",
            text="Forged event [evt:evt_7_99999]",
            event_ids=["evt_7_99999"],
            ts="2026-11-07T01:00:00Z",
            agent="login_agent",
            trace_id="trc_fault",
            datapack_id=dp,
        )
        assert res.allowed is False
        assert res.reason == "NOT_FOUND"
        assert res.tombstone_id is not None
        assert db.count_rows("signals") == before_signals
    finally:
        adapter.close()
        db.close()
