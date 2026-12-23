"""Hypothesis property-based fuzzing suite for the governance core (A3)."""

from __future__ import annotations

import json
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import format_pattern_text, parse_pattern_header
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.egap import EGAPGate, has_pii
from watchtower.feedback import FeedbackError, FeedbackStore
from watchtower.ids import sha256_text
from watchtower.lineage import LineageWriter
from watchtower.revocation import canonical_json
from watchtower.tombstones import TombstoneStore


@given(text=st.text(min_size=0, max_size=200))
@settings(max_examples=100, deadline=None)
def test_fuzz_has_pii_never_crashes(text: str) -> None:
    res = has_pii(text)
    assert res is None or res in {"email", "ssn", "card", "phone"}


@given(
    payload=st.dictionaries(
        keys=st.text(min_size=1, max_size=12),
        values=st.one_of(st.integers(), st.booleans(), st.text(max_size=20), st.none()),
        max_size=6,
    )
)
@settings(max_examples=100, deadline=None)
def test_fuzz_canonical_json_stable(payload: dict) -> None:
    a = canonical_json(payload)
    b = canonical_json(dict(reversed(list(payload.items()))))
    assert a == b
    assert sha256_text(a) == sha256_text(b)
    assert json.loads(a) == payload


@given(
    pid=st.from_regex(r"pat_[a-z0-9]{1,8}", fullmatch=True),
    body=st.text(min_size=1, max_size=80).filter(lambda s: "\n" not in s),
)
@settings(max_examples=100, deadline=None)
def test_fuzz_bpv_header_roundtrip(pid: str, body: str) -> None:
    full = format_pattern_text(pid, valid_from="2026-11-07T00:00:00Z", valid_to="open", superseded_by="none", body=body)
    parsed = parse_pattern_header(full)
    assert parsed is not None
    assert parsed["pid"] == pid
    assert parsed["vt"] == "open"


@given(
    kind=st.text(max_size=20),
    text=st.text(max_size=100),
    event_ids=st.lists(st.text(max_size=16), max_size=7),
)
@settings(max_examples=60, deadline=None)
def test_fuzz_egap_never_crashes_or_silently_accepts(kind: str, text: str, event_ids: list[str]) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp / "fuzz.db"}))
        db.init_schema()
        lineage = LineageWriter(db)
        ts = TombstoneStore(db, lineage=lineage)
        gate = EGAPGate(db=db, lineage=lineage, tombstones=ts)
        adapter = LocalMekoAdapter(tmp / "local")
        try:
            dp = adapter.datapack_create("signals")
            res = gate.gate_add_signal(
                adapter,
                kind=kind,
                text=text,
                event_ids=event_ids,
                ts="2026-11-07T00:00:00Z",
                agent="login_agent",
                trace_id="trc_fuzz",
                datapack_id=dp,
            )
            assert res.allowed is False
            assert isinstance(res.reason, str) and len(res.reason) > 0
        finally:
            adapter.close()
            db.close()


@given(
    actor=st.sampled_from(["login_agent", "device_agent", "support_agent", "transaction_agent", "lead_investigator"]),
    outcome=st.sampled_from(["confirmed_fraud", "confirmed_benign", "step_up_success"]),
)
@settings(max_examples=50, deadline=None)
def test_fuzz_feedback_rejects_agent_self_confirmation(actor: str, outcome: str) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": Path(td) / "fb.db"}))
        db.init_schema()
        lineage = LineageWriter(db)
        fb = FeedbackStore(db, lineage)
        try:
            try:
                fb.ingest_one(
                    {"outcome": outcome, "strength": "strong" if "confirmed" in outcome else "weak"},
                    seed=7,
                    source="ground_truth",
                    actor=actor,
                    trace_id="trc_fuzz_fb",
                )
                raise AssertionError("Agent self-confirmation should have been rejected")
            except FeedbackError:
                pass
        finally:
            db.close()
