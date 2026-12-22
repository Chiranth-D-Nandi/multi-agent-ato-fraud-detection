"""Behavioral fidelity tests for generated ATO and benign lookalike chains."""

from __future__ import annotations

import re
from pathlib import Path

from watchtower.db import parse_iso
from watchtower.generator.events import generate, load_jsonl

VALID_TYPES = frozenset(
    {
        "login_success",
        "login_fail",
        "new_device",
        "password_reset_request",
        "password_reset_confirm",
        "geo_change",
        "support_contact",
        "support_verification",
        "small_txn",
        "txn_attempt",
        "payout_attempt",
    }
)
VALID_CHANNELS = frozenset({"login", "device", "support", "transaction"})
IP_RE = re.compile(r"^(10\.|192\.168\.|198\.51\.100\.|203\.0\.113\.)")


def test_stream_counts_and_constraints(tmp_path: Path) -> None:
    meta = generate(7, tmp_path)
    events = load_jsonl(meta.events_path)
    assert 1800 <= len(events) <= 2200
    assert len(meta.planted) == 12
    assert len(meta.benign) == 6

    for ev in events:
        assert ev["event_type"] in VALID_TYPES
        assert ev["channel"] in VALID_CHANNELS
        assert IP_RE.match(ev["ip"]), f"Non-reserved IP: {ev['ip']}"

    # Fast-burn bursts have >=5 login_fail
    for i in range(1, 4):
        grp = f"ato_fast_{i:02d}"
        grp_evs = [e for e in events if e["planted_group"] == grp]
        fails = [e for e in grp_evs if e["event_type"] == "login_fail"]
        assert len(fails) >= 5
        assert any(e["event_type"] == "payout_attempt" for e in grp_evs)

    # Slow-burn spans >= 5h50m
    for i in range(1, 4):
        grp = f"ato_slow_{i:02d}"
        grp_evs = [e for e in events if e["planted_group"] == grp]
        span = (parse_iso(grp_evs[-1]["ts"]) - parse_iso(grp_evs[0]["ts"])).total_seconds()
        assert span >= 5 * 3600 + 50 * 60

    # Device farm shares dev_0042 across 5 distinct accounts
    dfarm_accts = {e["account_id"] for e in events if e["device_id"] == "dev_0042"}
    assert len(dfarm_accts) == 5

    # Benign family device has exactly 2 accounts
    fam_accts = {e["account_id"] for e in events if e["benign_group"] == "ben_family_dev_05"}
    assert len(fam_accts) == 2
