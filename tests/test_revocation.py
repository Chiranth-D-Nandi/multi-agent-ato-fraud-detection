"""Tests for revocation list and loopjacking approval binding (Section 2.6.4)."""

from __future__ import annotations

from pathlib import Path

import pytest

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import BPVManager
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.lineage import LineageWriter
from watchtower.revocation import ApprovalBindingError, RevocationManager
from watchtower.tombstones import TombstoneStore


def test_revocation_and_approval_binding(tmp_path: Path) -> None:
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "rev.db"}))
    db.init_schema()
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    rev = RevocationManager(db=db, lineage=lineage, tombstones=tombstones)
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns")

    bpv.promote(adapter, datapack_id=dp, pattern_id="pat_7_010", body="test revoke", evidence_event_ids=["evt_7_00001"], valid_from="2026-11-07T01:00:00Z")
    rev.revoke("pat_7_010", reason="false positive cluster", actor="reviewer", at_ts="2026-11-07T02:00:00Z")
    assert "pat_7_010" in rev.revoked_pattern_ids()
    assert bpv.live_patterns("2026-11-07T03:00:00Z") == []

    req = {"pattern_id": "pat_7_011", "evidence_event_ids": ["evt_7_00002"], "datapack": "patterns"}
    apr_id, _ = rev.create_approval("trc_bind_1", req)

    # Mutated payload rejected
    with pytest.raises(ApprovalBindingError, match="APPROVAL_BINDING_MISMATCH"):
        rev.verify_and_consume_approval(approval_id_val=apr_id, trace_id="trc_bind_1", request={**req, "pattern_id": "pat_9_999"})

    # Wrong trace_id rejected
    with pytest.raises(ApprovalBindingError, match="APPROVAL_BINDING_MISMATCH"):
        rev.verify_and_consume_approval(approval_id_val=apr_id, trace_id="trc_other", request=req)

    # Exact match succeeds once; reuse fails
    assert rev.verify_and_consume_approval(approval_id_val=apr_id, trace_id="trc_bind_1", request=req) is True
    with pytest.raises(ApprovalBindingError, match="STALE_APPROVAL"):
        rev.verify_and_consume_approval(approval_id_val=apr_id, trace_id="trc_bind_1", request=req)

    adapter.close()
    db.close()
