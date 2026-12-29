"""Shared Agent Lab & case-memory helpers (used by REST API, MCP server, and framework tools)."""

from __future__ import annotations

import json
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from watchtower.adapters.cloud_meko import CloudMekoAdapter
from watchtower.adapters.llm import NullLLM
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.agents import (
    DeviceAgent,
    LeadInvestigator,
    LoginAgent,
    SupportAgent,
    TransactionAgent,
)
from watchtower.agents.base import AgentContext
from watchtower.bpv import BPVManager
from watchtower.config import REPO_ROOT, load_settings
from watchtower.db import Database
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore

DIST_REPLAY_PATH = REPO_ROOT / "dist" / "data" / "replay.json"

REAL_AGENT_CLASSES: dict[str, Any] = {
    LoginAgent.name: LoginAgent,
    DeviceAgent.name: DeviceAgent,
    SupportAgent.name: SupportAgent,
    TransactionAgent.name: TransactionAgent,
    LeadInvestigator.name: LeadInvestigator,
}

AGENT_META: dict[str, dict[str, str]] = {
    "login_agent": {"plain_name": "Login watcher", "channel": "login"},
    "device_agent": {"plain_name": "Device watcher", "channel": "device"},
    "support_agent": {"plain_name": "Support watcher", "channel": "support"},
    "transaction_agent": {"plain_name": "Transaction watcher", "channel": "transaction"},
    "lead_investigator": {"plain_name": "Lead Investigator", "channel": "all"},
}


def load_replay_data() -> dict[str, Any]:
    if not DIST_REPLAY_PATH.exists():
        return {"scenarios": [], "signals": [], "patterns": [], "tombstones": []}
    return json.loads(DIST_REPLAY_PATH.read_text(encoding="utf-8"))


def find_decision_record(decision_id: str) -> dict[str, Any] | None:
    replay = load_replay_data()
    for sc in replay.get("scenarios", []):
        for card in sc.get("cards", []):
            if card.get("decision_id") == decision_id:
                return {**card, "scenario_id": sc["id"]}
    # Fallback to recent live decisions if queried by live decision id
    from watchtower.web.live import get_live_engine

    snap = get_live_engine().snapshot()
    for ev in snap.get("recent_events", []):
        if ev.get("id") == decision_id:
            return ev
    return None


def _select_events_for_agent(agent_name: str, scenario_id: str) -> list[dict[str, Any]]:
    replay = load_replay_data()
    sid = scenario_id.upper()
    scenarios = replay.get("scenarios", [])
    chosen = next((s for s in scenarios if str(s.get("id", "")).upper() == sid), None)
    if chosen is None and scenarios:
        chosen = scenarios[0]
    events = [e for e in (chosen.get("events", []) if chosen else []) if isinstance(e, dict) and e.get("event_type")]
    if not events:
        # Synthesize minimal deterministic input from scenario id when governance scenario has no stream events
        return [
            {
                "event_id": f"probe_{sid.lower()}_01",
                "seq": 1,
                "ts": "2026-11-07T00:00:00Z",
                "account_id": f"acct_{sid.lower()}_01",
                "channel": AGENT_META[agent_name]["channel"] if agent_name != "lead_investigator" else "transaction",
                "event_type": "password_reset_request" if agent_name == "support_agent" else "login_fail",
                "device_id": f"dev_{sid.lower()}_01",
                "geo": "US",
                "amount_usd": 1200.0,
                "payload_text": f"scenario {sid} agent test probe",
            }
        ]
    return events


def run_agent_test(
    agent_name: str,
    scenario_id: str = "S1",
    *,
    custom_event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one real Watchtower agent class directly on scenario or custom event data."""
    if agent_name not in REAL_AGENT_CLASSES:
        raise KeyError(f"Unknown agent: {agent_name}")

    t0 = time.perf_counter()
    exec_id = f"agt_{uuid.uuid4().hex[:10]}"
    events = [custom_event] if custom_event else _select_events_for_agent(agent_name, scenario_id)
    cls = REAL_AGENT_CLASSES[agent_name]
    agent_obj = cls()
    meta = AGENT_META[agent_name]

    with tempfile.TemporaryDirectory(prefix="wt_agent_lab_", ignore_cleanup_errors=True) as tmp_dir:
        tmp_path = Path(tmp_dir)
        settings = load_settings({"db_backend": "sqlite", "sqlite_db_path": tmp_path / "lab.db"})
        db = Database(settings)
        db.init_schema()
        lineage = LineageWriter(db)
        ts_store = TombstoneStore(db, lineage=lineage)
        bpv = BPVManager(db=db, lineage=lineage, tombstones=ts_store)
        rev = RevocationManager(db=db, lineage=lineage)
        adapter = LocalMekoAdapter(tmp_path / "meko")
        sig_dp = adapter.datapack_create("signals")
        pat_dp = adapter.datapack_create("patterns")
        ctx = AgentContext(
            arm="C",
            seed=7,
            cfg=settings.thresholds,
            db=db,
            adapter=adapter,
            lineage=lineage,
            bpv=bpv,
            revocation=rev,
            llm=NullLLM(),
            signals_dp_id=sig_dp,
            patterns_dp_id=pat_dp,
        )

        # Ingest events into real SQLite schema so Q1..Q5 queries hit real SQL rows
        allowed_types = {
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
        allowed_channels = {"login", "device", "support", "transaction"}
        normalized_events: list[dict[str, Any]] = []
        for idx, ev in enumerate(events):
            ev_type = str(ev.get("event_type") or "login_fail")
            if ev_type not in allowed_types:
                ev_type = "txn_attempt"
            ch = str(ev.get("channel") or meta["channel"] or "login")
            if ch not in allowed_channels:
                ch = "transaction"
            normalized_events.append(
                {
                    "event_id": str(ev.get("event_id") or f"{exec_id}_ev_{idx + 1}"),
                    "seed": 7,
                    "seq": int(ev.get("seq") or idx + 1),
                    "ts": str(ev.get("ts") or "2026-11-07T00:00:00Z"),
                    "account_id": str(ev.get("account_id") or "acct_0001"),
                    "channel": ch,
                    "event_type": ev_type,
                    "ip": ev.get("ip"),
                    "device_id": ev.get("device_id"),
                    "geo": ev.get("geo") or "US",
                    "amount_usd": float(ev.get("amount_usd") or 0.0),
                    "payload_text": str(ev.get("payload_text") or ""),
                }
            )
        db.insert_events(normalized_events)

        signals_raw: list[dict[str, Any]] = []
        signals_human: list[str] = []
        decision_out: dict[str, Any] | None = None
        last_ev = normalized_events[-1]

        try:
            if agent_name == "lead_investigator":
                specialists = [LoginAgent(), DeviceAgent(), SupportAgent(), TransactionAgent()]
                for ev_norm in normalized_events:
                    for sp in specialists:
                        for sig in sp.on_event(ev_norm, ctx, exec_id):
                            mid = adapter.memory_add(
                                sig_dp, sig.text, kind=sig.kind, tags=[sp.name], evidence=sig.event_ids
                            )
                            ctx.active_signals_by_account.setdefault(sig.account_id, []).append(
                                {
                                    "agent": sp.name,
                                    "kind": sig.kind,
                                    "text": sig.text,
                                    "ts": sig.ts,
                                    "memory_id": mid,
                                    "event_ids": sig.event_ids,
                                }
                            )
                dec = agent_obj.adjudicate(last_ev, ctx)
                decision_out = {
                    "decision_id": dec.decision_id,
                    "action": dec.action.upper(),
                    "primary_reason": dec.primary_reason,
                    "summary": dec.summary,
                    "channels_triggered": dec.channels_triggered,
                    "evidence_count": len(dec.evidence_event_ids),
                    "sql_checks": dec.sql_checks,
                    "memory_ids": dec.memory_ids,
                }
                signals_human.append(f"Verdict {dec.action.upper()}: {dec.primary_reason}")
                signals_raw.append(decision_out)
            else:
                for ev_norm in normalized_events:
                    for sig in agent_obj.on_event(ev_norm, ctx, exec_id):
                        signals_human.append(f"{sig.kind}: {sig.text[:140]}")
                        signals_raw.append(
                            {
                                "kind": sig.kind,
                                "account_id": sig.account_id,
                                "event_ids": sig.event_ids,
                                "window": sig.window,
                                "text": sig.text,
                            }
                        )
        finally:
            adapter.close()
            db.close()

    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    # P0: Dedupe repeated signal lines and lead with one plain English sentence per agent
    deduped_raw: list[dict[str, Any]] = []
    seen_sigs: set[tuple[str, str]] = set()
    for s in signals_raw:
        key = (str(s.get("kind") or s.get("action") or ""), str(s.get("account_id") or ""))
        if key not in seen_sigs:
            seen_sigs.add(key)
            deduped_raw.append(s)
    acct_id = str(last_ev.get("account_id") or "acct_0001")
    if decision_out is not None:
        headline = f"{meta['plain_name']} decided {decision_out['action']} on {acct_id}: {decision_out['primary_reason']}."
    elif signals_raw:
        kind_counts: dict[str, int] = {}
        for s in signals_raw:
            k = str(s.get("kind") or "SIGNAL").replace("_", " ").lower()
            kind_counts[k] = kind_counts.get(k, 0) + 1
        top_kind, top_n = max(kind_counts.items(), key=lambda kv: kv[1])
        headline = f"{meta['plain_name']} raised {len(signals_raw)} {top_kind} signal(s) on {acct_id} ({len(events)} events checked)."
        if top_n > 1 and agent_name == "login_agent":
            headline = f"{meta['plain_name']} found a repeated failed-login burst ({len(signals_raw)} alerts) on {acct_id}."
    else:
        headline = f"{meta['plain_name']} checked {len(events)} event(s) on {acct_id} and found no anomaly."

    human_summary_list = [headline]
    for s in deduped_raw[:3]:
        if decision_out is None:
            human_summary_list.append(f"{s.get('kind', 'SIGNAL')}: {len(s.get('event_ids', []))} linked event(s) ({s.get('window', 'window')})")

    input_summary = (
        f"Scenario {scenario_id.upper()}: {len(events)} event(s), "
        f"account={acct_id}, last_event={last_ev.get('event_type')}, "
        f"amount=${float(last_ev.get('amount_usd') or 0.0):.2f}"
    )
    return {
        "execution_id": exec_id,
        "agent": agent_name,
        "plain_name": meta["plain_name"],
        "channel": meta["channel"],
        "scenario_id": scenario_id.upper(),
        "headline": headline,
        "input_summary": input_summary,
        "events_evaluated": len(events),
        "signals_count": len(signals_raw),
        "signals_unique_count": len(deduped_raw),
        "signals_human": human_summary_list,
        "signals_raw": signals_raw,
        "decision": decision_out,
        "sql_queries_run": sorted(set(q.get("query") for q in ctx.sql_cache if q.get("query"))),
        "duration_ms": duration_ms,
    }


def search_case_memory(account: str, query: str, top_k: int = 5) -> dict[str, Any]:
    """Read real memories via configured Meko Cloud adapter or local Meko store."""
    t0 = time.perf_counter()
    settings = load_settings()
    combined_query = f"{account} {query}".strip()

    if (
        settings.meko_mode == "cloud"
        and settings.meko_api_key
        and settings.meko_datapack_signals_id
    ):
        adapter = CloudMekoAdapter(
            mcp_url=settings.meko_mcp_url,
            rest_url=settings.meko_rest_url,
            api_key=settings.meko_api_key,
            dp_names={settings.meko_datapack_signals_id: "signals"},
        )
        try:
            hits = adapter.memory_search(settings.meko_datapack_signals_id, combined_query, top_k=top_k)
            return {
                "source": "meko_cloud_mcp",
                "datapack_id": settings.meko_datapack_signals_id,
                "account": account,
                "query": query,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "hits": [
                    {
                        "memory_id": h.memory_id,
                        "text": h.text,
                        "kind": h.kind,
                        "score": h.score,
                    }
                    for h in hits
                ],
                "result_ids": [h.memory_id for h in hits if h.memory_id],
            }
        finally:
            adapter.close()

    # Local Meko adapter seeded with real replay signals (no parallel mock!)
    replay = load_replay_data()
    with tempfile.TemporaryDirectory(prefix="wt_mem_search_", ignore_cleanup_errors=True) as tmp_dir:
        local = LocalMekoAdapter(Path(tmp_dir))
        try:
            dp_id = local.datapack_create("signals")
            for sig in replay.get("signals", [])[:80]:
                local.memory_add(
                    dp_id,
                    str(sig.get("text") or ""),
                    kind=str(sig.get("kind") or "SIGNAL"),
                    tags=[str(sig.get("agent") or "watchtower")],
                    evidence=[str(sig.get("signal_id") or "")],
                )
            for pat in replay.get("patterns", [])[:20]:
                local.memory_add(
                    dp_id,
                    str(pat.get("text") or ""),
                    kind="PATTERN",
                    tags=["lead_investigator"],
                    evidence=[str(pat.get("pattern_id") or "")],
                )
            hits = local.memory_search(dp_id, combined_query, top_k=top_k)
            return {
                "source": "local_meko",
                "datapack_id": dp_id,
                "account": account,
                "query": query,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "hits": [
                    {
                        "memory_id": h.memory_id,
                        "text": h.text,
                        "kind": h.kind,
                        "score": h.score,
                    }
                    for h in hits
                ],
                "result_ids": [h.memory_id for h in hits if h.memory_id],
            }
        finally:
            local.close()
