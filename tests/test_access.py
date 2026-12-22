"""Tests for datapack-per-role access separation (S5, Section 2.6.5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from watchtower.access import enforce_access
from watchtower.adapters.base import AccessDenied
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.lineage import LineageWriter


def test_access_matrix_and_billing_denial(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "acc.db"}))
    db.init_schema()
    lineage = LineageWriter(db)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp_sig = adapter.datapack_create("signals")
    dp_pat = adapter.datapack_create("patterns")

    # Channel agent can read/write signals, NOT patterns
    enforce_access(adapter=adapter, lineage=lineage, datapack_id=dp_sig, datapack_name="signals", principal="login_agent", op="memory_add", trace_id="t1")
    with pytest.raises(AccessDenied):
        enforce_access(adapter=adapter, lineage=lineage, datapack_id=dp_pat, datapack_name="patterns", principal="login_agent", op="memory_search", trace_id="t2")

    # Billing agent denied on both
    with pytest.raises(AccessDenied, match="datapack-scoped"):
        enforce_access(adapter=adapter, lineage=lineage, datapack_id=dp_pat, datapack_name="patterns", principal="billing_agent", op="artifact_get", trace_id="t3")
    with pytest.raises(AccessDenied, match="datapack-scoped"):
        enforce_access(adapter=adapter, lineage=lineage, datapack_id=dp_pat, datapack_name="patterns", principal="billing_agent", op="memory_search", trace_id="t4")

    assert lineage.count_action("access_deny") == 3
    adapter.close()
    db.close()
