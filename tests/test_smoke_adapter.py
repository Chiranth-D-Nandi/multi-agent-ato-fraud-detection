"""Phase 1 smoke tests for LocalMekoAdapter, CloudMekoAdapter payload guard, and KB format gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from watchtower.adapters.base import UnsupportedFormat
from watchtower.adapters.cloud_meko import CloudMekoAdapter, strip_forbidden_scope
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.quota import QuotaLedger


def test_local_adapter_round_trip(tmp_path: Path) -> None:
    quota = QuotaLedger(tmp_path / "quota.jsonl", mode="local", run_key="smoke")
    adapter = LocalMekoAdapter(tmp_path / "local", quota=quota)

    dp_sig = adapter.datapack_create("signals", "standard")
    dp_pat = adapter.datapack_create("patterns", "standard")
    assert dp_sig != dp_pat

    # Issue #588: newly added memory must be returned immediately on first search
    mem_id = adapter.memory_add(
        dp_sig,
        "LOGIN_ANOMALY: acct_0001 — 6 failed logins in 10m. Evidence: [evt:evt_7_00001]",
        kind="LOGIN_ANOMALY",
        tags=["login", "acct_0001"],
        evidence=["evt_7_00001"],
    )
    hits = adapter.memory_search(dp_sig, "acct_0001 failed logins", top_k=5)
    assert any(h.memory_id == mem_id for h in hits)
    assert adapter.memory_get(dp_sig, mem_id) is not None

    # Conversation read-after-write check (meko-skills #17)
    conv_id = adapter.conversation_create(dp_sig, "case:7")
    adapter.conversation_add_message(conv_id, "system", "event batch 1")
    msgs = adapter.conversation_get(conv_id)
    assert len(msgs) == 1
    assert msgs[0].text == "event batch 1"

    # Artifact put/get + sha256
    payload = b'{"decision":"block","reason":"test"}'
    ref = adapter.artifact_put(dp_pat, "card_dec_test", payload)
    assert len(ref.sha256) == 64
    assert adapter.artifact_get(dp_pat, ref.artifact_id) == payload

    # No delete path on conversations
    assert not hasattr(adapter, "conversation_delete")
    adapter.close()


def test_kb_rejects_non_markdown(tmp_path: Path) -> None:
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("patterns", "standard")
    for ext in (".pdf", ".json", ".xml", ".html"):
        bad = tmp_path / f"bad{ext}"
        bad.write_text("dummy", encoding="utf-8")
        with pytest.raises(UnsupportedFormat):
            adapter.kb_add_doc(dp, str(bad))

    good = tmp_path / "playbook.md"
    good.write_text("# ATO Playbook\nBlock payout attempts with 3+ channels.", encoding="utf-8")
    doc_id = adapter.kb_add_doc(dp, str(good))
    assert doc_id.startswith("kb_")
    hits = adapter.kb_search(dp, "payout channels")
    assert len(hits) == 1
    adapter.close()


def test_cloud_payload_never_serializes_scope() -> None:
    adapter = CloudMekoAdapter(
        mcp_url="https://mcp.example.invalid/mcp",
        rest_url="https://api.example.invalid",
        api_key="test-key",
    )
    payload = adapter.build_mcp_payload(
        "memory_search",
        {"datapack_id": "dp_signals", "query": "login_fail", "top_k": 5},
    )
    assert "scope" not in str(payload)
    assert payload["params"]["arguments"]["datapack_id"] == "dp_signals"

    with pytest.raises(ValueError, match="scope"):
        strip_forbidden_scope({"params": {"arguments": {"scope": "user"}}})
