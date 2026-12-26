"""Tests for MEGA-PROMPT P0 search-hits fix, D3 belief revision, D7 federation, and bonus MVPs."""

from __future__ import annotations

import json
from pathlib import Path

from watchtower.adapters.cloud_meko import CloudMekoAdapter
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.core100x.belief_revision import BeliefFact, BeliefRevisionEngine
from watchtower.core100x.bonus_mvps import (
    AgentTrustGraph,
    ContextBlockCache,
    PrivacyBudgetTracker,
    PromotionAuditLedger,
    animated_flow_edges,
    build_handoff_map,
    build_regulatory_pack,
    can_promote_in_role,
    check_token_budget,
    choose_query_path,
    marginal_contribution,
    migrate_context_schema,
    render_markdown_row,
    retrieval_score_drops,
    rot_defense_pass,
    share_page_stats,
    tenant_partition_key,
)
from watchtower.core100x.contracts import ContextItem, ContextPack
from watchtower.core100x.federation import FederatedClient, MultiClientFederation


def test_p0_cloud_mcp_envelope_unwrap_regression() -> None:
    adapter = CloudMekoAdapter(
        mcp_url="https://mcp.mekodata.ai/mcp",
        rest_url="https://api.mekodata.ai",
        api_key="placeholder-not-a-key",
    )
    envelope = {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {
                        "hits": [
                            {
                                "memory_id": "mem_1",
                                "text": "pat_7_smoke SUPPORT_RISK reset payout chain",
                                "kind": "PATTERN",
                                "tags": ["smoke"],
                                "evidence": ["evt_1"],
                                "score": 0.91,
                            }
                        ]
                    }
                ),
            }
        ],
        "isError": False,
    }
    unwrapped = adapter._unwrap_mcp_result(envelope)
    assert len(unwrapped["hits"]) == 1
    assert unwrapped["hits"][0]["memory_id"] == "mem_1"


def test_live_cloud_memory_search_shape_roundtrip() -> None:
    """Regression test using the exact SSE JSON shape captured from a live Meko Cloud call."""
    import httpx

    adapter = CloudMekoAdapter(
        mcp_url="https://mcp.mekodata.ai/mcp",
        rest_url="https://api.mekodata.ai",
        api_key="placeholder-not-a-key",
    )
    conv_id = "acb31a44c7664818ba48b3a80c3b4ab3"
    dp_id = "66634d44-1a5b-4d54-a5e5-6267af4c7a9d"
    adapter._conv_ids[dp_id] = conv_id

    live_payload = {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "results": [
                                {
                                    "id": "d20ec49b-16a0-48ac-b4a8-a3c2304f1c50",
                                    "memory": "Fast-burn ATO payout blocked after failed login burst, new device, and password reset request. [P:pat_7_smoke]",
                                    "hash": "fa7f019650b7ce87a4b87e78d68e92d4",
                                    "metadata": {
                                        "kind": "PATTERN",
                                        "tags": ["smoke", "ato"],
                                        "meko_datapack_id": dp_id,
                                    },
                                    "score": 0.33528044731481327,
                                    "created_at": "2026-12-26T08:08:24.736014+00:00",
                                    "updated_at": "2026-12-26T08:08:24.736014+00:00",
                                    "raw_similarity_score": 0.6548876065635779,
                                    "user_id": "3acddbeb-4fc2-4db2-ad08-12d51493b155",
                                    "agent_id": "meko_agent",
                                    "run_id": conv_id,
                                    "role": "user",
                                }
                            ]
                        }
                    ),
                }
            ],
            "isError": False,
        },
    }

    def fake_post(url: str, json: dict) -> httpx.Response:
        del url, json
        sse_body = f"event: message\ndata: {__import__('json').dumps(live_payload)}\n\n"
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=sse_body.encode("utf-8"),
            request=httpx.Request("POST", "https://mcp.mekodata.ai/mcp"),
        )

    adapter._client.post = fake_post  # type: ignore[method-assign]
    hits = adapter.memory_search(dp_id, "Why was the fast-burn ATO payout blocked?", top_k=5)
    assert len(hits) == 1
    assert hits[0].memory_id == "d20ec49b-16a0-48ac-b4a8-a3c2304f1c50"
    assert "pat_7_smoke" in hits[0].text
    assert hits[0].kind == "PATTERN"
    assert hits[0].tags == ["smoke", "ato"]
    assert hits[0].score == 0.6548876065635779


def test_p0_local_memory_write_and_search_roundtrip(tmp_path: Path) -> None:
    adapter = LocalMekoAdapter(tmp_path / "local")
    dp = adapter.datapack_create("signals")
    mid = adapter.memory_add(
        dp,
        "[P:pat_rt] sim swap velocity burst blocked before payout",
        kind="PATTERN",
        tags=["rt"],
        evidence=["evt_rt_1"],
    )
    assert mid
    hits = adapter.memory_search(dp, "sim swap velocity burst", top_k=5)
    assert len(hits) >= 1
    assert any("pat_rt" in h.text for h in hits)


def test_dimension_3_belief_revision_mvps_21_to_30() -> None:
    eng = BeliefRevisionEngine()
    f1 = BeliefFact(
        fact_id="f1",
        subject="acct_1",
        predicate="risk_state",
        value="high",
        source="analyst_verified",
        valid_from="2026-01-01T00:00:00Z",
        last_verified_at="2026-01-02T00:00:00Z",
        evidence=["e1", "e2"],
        decision_ids=["dec_10", "dec_11"],
    )
    f2 = BeliefFact(
        fact_id="f2",
        subject="acct_1",
        predicate="risk_state",
        value="low",
        source="tool_output",
        valid_from="2026-02-01T00:00:00Z",
        evidence=["e3"],
    )
    assert eng.assert_fact(f1) == []
    assert eng.snapshot("s1") == 1
    conflicts = eng.assert_fact(f2, reason_code="contradicting_tool")
    assert conflicts == ["f1"]
    assert len(eng.active_at("2026-03-01T00:00:00Z", subject="acct_1")) == 2
    tree = eng.conflict_resolution_tree("acct_1", "risk_state")
    assert tree["resolution"] == "f1"
    assert eng.snapshot("s2") == 2
    diff = eng.what_changed_diff("s1", "s2")
    assert any("Added fact f2" in line for line in diff)
    assert len(eng.revision_log) == 2
    assert eng.triangulate(device_mismatch=True, sim_swap=True, geo_jump=True, velocity_spike=False)["verdict"] == "BLOCK"
    assert "f1" in eng.stale_facts("2026-04-01T00:00:00Z", max_age_days=30)
    assert eng.preview_revision_impact("f1") == ["dec_10", "dec_11"]
    eng.restore("s1")
    assert list(eng.facts.keys()) == ["f1"]


def test_dimension_7_federation_mvps_61_to_70() -> None:
    fed = MultiClientFederation()
    fed.register(FederatedClient("claude_code", "langgraph", "login_agent", {"sql", "memory"}))
    fed.register(FederatedClient("cursor", "autogen", "device_agent", {"memory", "trace"}))
    fed.register(FederatedClient("watchtower_custom", "crewai", "lead_investigator", {"sql", "memory", "trace"}))
    assert len(fed.clients) == 3

    pack = ContextPack(
        caseId="c1",
        role="login_agent",
        items=[
            ContextItem("sql", "t1", 1.0, "pg"),
            ContextItem("memory", "m1", 0.9, "meko"),
            ContextItem("trace", "tr1", 0.8, "dag"),
        ],
        rotScore=0.1,
    )
    hs = fed.a2a_handshake("claude_code", "cursor", pack)
    assert hs["items_sent"] == 2  # memory + trace only (negotiated capabilities)

    norm = fed.normalize_tool_output("siem", {"user_id": "acct_7", "label": "sim_swap", "score": 0.95})
    assert norm["entity"] == "acct_7"

    assert fed.report_health("cursor", latency_ms=2500.0, error_rate=0.4) == "degraded"
    assert fed.write_shared_fact("claude_code", "acct_7", "risk") == "accepted"
    assert fed.write_shared_fact("watchtower_custom", "acct_7", "safe") == "conflict_queued"
    assert len(fed.replay_session()) >= 5
    assert fed.swap_client("cursor", FederatedClient("cursor_v2", "autogen", "device_agent")) is True
    exported = json.loads(fed.export_audit_json())
    assert "claude_code" in exported["clients"]
    assert len(exported["conflicts"]) == 1


def test_all_bonus_mvps_covered() -> None:
    assert choose_query_path(latency_budget_ms=5.0, cost_budget_usd=0.001) == "sql_indexed"
    assert choose_query_path(latency_budget_ms=20.0, cost_budget_usd=0.01, need_graph=True) == "recursive_cte_graph"
    migrated = migrate_context_schema({"caseId": "c1", "schema_version": 1}, target_version=2)
    assert migrated["schema_version"] == 2 and migrated["rotScore"] == 0.0

    ledger = PromotionAuditLedger()
    ledger.record(memory_id="m1", verdict="promote", voters=["a", "b"], score=0.9)
    assert len(ledger.entries) == 1

    tg = AgentTrustGraph()
    assert tg.update("agent_x", -0.4) < 0.5
    assert tg.can_write("agent_x") is False

    assert can_promote_in_role("billing_agent", "patterns") is False
    assert can_promote_in_role("lead_investigator", "patterns") is True

    pb = PrivacyBudgetTracker(limit=0.5)
    assert pb.charge("a1", 0.3) is True
    assert pb.charge("a1", 0.3) is False
    assert len(tenant_partition_key("org_a", "m1")) == 16

    assert retrieval_score_drops([0.9, 0.5, 0.6]) == [1]
    assert "a" in build_handoff_map([("a", "b", "sig")])["nodes"]
    assert check_token_budget(500, 400)["throttled"] is True

    cache = ContextBlockCache()
    cache.get_or_set("k", 1)
    cache.get_or_set("k", 1)
    assert cache.hit_rate() == 0.5
    assert rot_defense_pass(0.8, 0.3) is True

    assert build_regulatory_pack("c1", ["t1"], "BLOCK")["standard"] == "audit_ready_v1"
    assert marginal_contribution(1.0, 0.82) == 0.18
    assert "full" in render_markdown_row("full", 1.0, 0.0, 13.88, 0.003)
    assert len(animated_flow_edges()) == 4
    assert share_page_stats(1.0, 0.0, 0.0)["public_url"].endswith(".vercel.app/")
