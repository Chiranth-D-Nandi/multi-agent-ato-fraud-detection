"""Schema & SQL contract tests."""

from __future__ import annotations

from pathlib import Path

from watchtower.config import QUERIES_DIR, SCHEMA_PATH, load_settings
from watchtower.db import Database


def test_postgres_schema_file_contains_all_tables() -> None:
    sql = SCHEMA_PATH.read_text(encoding="utf-8")
    for table in (
        "events",
        "signals",
        "patterns",
        "lineage",
        "revocations",
        "tombstones",
        "checkpoints",
        "approvals",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql


def test_named_queries_exist() -> None:
    expected = [
        "q1_login_velocity.sql",
        "q2_device_fanout.sql",
        "q3_reset_chain.sql",
        "q4_txn_velocity.sql",
        "q5_geo_context.sql",
        "q6_patterns_current.sql",
        "q6_patterns_at.sql",
    ]
    for name in expected:
        assert (QUERIES_DIR / name).exists(), f"Missing {name}"


def test_sqlite_schema_init_and_tables(tmp_path: Path) -> None:
    settings = load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "t.db"})
    db = Database(settings)
    db.init_schema()
    for table in (
        "events",
        "signals",
        "patterns",
        "lineage",
        "revocations",
        "tombstones",
        "checkpoints",
        "approvals",
    ):
        assert db.count_rows(table) == 0
    db.close()
