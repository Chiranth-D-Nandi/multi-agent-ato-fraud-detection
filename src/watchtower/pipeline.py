"""Deterministic multi-agent orchestrator, checkpointing, and crash+resume (Section 2.2 & 2.7)."""

from __future__ import annotations

import json
import os
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from watchtower.adapters import get_llm
from watchtower.adapters.base import MekoAdapter
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.agents import (
    DeviceAgent,
    LeadInvestigator,
    LoginAgent,
    SupportAgent,
    TransactionAgent,
)
from watchtower.agents.base import AgentContext, Decision
from watchtower.bpv import BPVManager
from watchtower.config import load_config_json
from watchtower.db import Database, iso_utc
from watchtower.egap import EGAPGate
from watchtower.generator.events import load_jsonl
from watchtower.ids import artifact_id, sha256_bytes, trace_id
from watchtower.lineage import LineageWriter
from watchtower.quota import QuotaLedger
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore


@dataclass
class RunResult:
    arm: str
    seed: int
    events_count: int
    events_sha256: str
    metrics: dict[str, Any]
    decisions: list[dict[str, Any]] = field(default_factory=list)
    trace_cards: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _save_checkpoint(
    db: Database,
    lineage: LineageWriter,
    run_key: str,
    last_seq: int,
    state: dict[str, Any],
    seed: int,
    arm: str,
) -> None:
    payload = json.dumps(state, default=str)
    now = iso_utc()
    with db.connect() as conn:
        if db.backend == "postgres":
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO checkpoints (run_key, last_seq, state, updated_at)
                    VALUES (%s, %s, %s::jsonb, %s)
                    ON CONFLICT (run_key) DO UPDATE
                    SET last_seq = EXCLUDED.last_seq, state = EXCLUDED.state, updated_at = EXCLUDED.updated_at
                    """,
                    (run_key, last_seq, payload, now),
                )
            conn.commit()
        else:
            conn.execute(
                """
                INSERT INTO checkpoints (run_key, last_seq, state, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(run_key) DO UPDATE
                SET last_seq = excluded.last_seq, state = excluded.state, updated_at = excluded.updated_at
                """,
                (run_key, last_seq, payload, now),
            )
            conn.commit()
    lineage.log(
        trace_id=trace_id(arm, seed, last_seq),
        actor="pipeline",
        action="checkpoint",
        ref_type="event",
        ref_id=str(last_seq),
        detail={"run_key": run_key, "last_seq": last_seq, "events_sha256": state.get("events_sha256")},
    )


def _load_checkpoint(db: Database, run_key: str) -> dict[str, Any] | None:
    with db.connect() as conn:
        if db.backend == "postgres":
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM checkpoints WHERE run_key = %s", (run_key,))
                row = cur.fetchone()
        else:
            row = conn.execute("SELECT * FROM checkpoints WHERE run_key = ?", (run_key,)).fetchone()
    if not row:
        return None
    d = dict(row)
    if isinstance(d.get("state"), str):
        d["state"] = json.loads(d["state"])
    return d


def _decision_to_card(d: Decision, event: dict[str, Any], arm: str) -> dict[str, Any]:
    art_id = artifact_id(d.decision_id)
    return {
        "decision_id": d.decision_id,
        "trace_id": d.trace_id,
        "artifact_id": art_id,
        "event_id": d.event_id,
        "seq": d.seq,
        "ts": event["ts"],
        "account_id": d.account_id,
        "event_type": event["event_type"],
        "channel": event["channel"],
        "arm": arm,
        "action": d.action.upper(),
        "primary_reason": d.primary_reason,
        "summary": d.summary,
        "claims": d.claims,
        "channels_triggered": d.channels_triggered,
        "evidence_event_ids": d.evidence_event_ids,
        "memory_ids": d.memory_ids,
        "sql_checks": d.sql_checks,
        "matched_pattern_ids": d.matched_pattern_ids,
        "ring_ids": d.ring_ids,
        "rings": d.rings,
        "memory_shortfall": d.memory_shortfall,
        "planted_group": event.get("planted_group"),
        "benign_group": event.get("benign_group"),
    }


def _compute_metrics(
    *,
    arm: str,
    seed: int,
    events: list[dict[str, Any]],
    decision_records: list[dict[str, Any]],
    false_alerts: int,
    gate_allows: int,
    gate_denies: int,
    restores: int,
    patterns_promoted: int,
    patterns_superseded: int,
    poison_accepted: int,
    traced_decisions: int,
    latencies_ms: list[float],
    tokens_in: int = 0,
    tokens_out: int = 0,
    cache_read_tokens: int = 0,
) -> dict[str, Any]:
    planted_groups: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        if e.get("planted_group"):
            planted_groups.setdefault(e["planted_group"], []).append(e)

    dec_by_eid = {d["event_id"]: d for d in decision_records}

    stopped_before_payout = 0
    dollar_protected = 0.0
    lead_steps_list: list[int] = []

    for _grp, grp_evs in sorted(planted_groups.items()):
        grp_evs.sort(key=lambda x: int(x["seq"]))
        stage1_seq = int(grp_evs[0]["seq"])
        payout_ev = next((e for e in reversed(grp_evs) if e["event_type"] == "payout_attempt"), None)
        if payout_ev is None:
            continue
        payout_seq = int(payout_ev["seq"])
        payout_dec = dec_by_eid.get(payout_ev["event_id"])
        early_stop = any(
            int(e["seq"]) < payout_seq
            and dec_by_eid.get(e["event_id"], {}).get("action") in ("block", "step_up")
            for e in grp_evs
        )
        payout_blocked = payout_dec is not None and payout_dec.get("action") == "block"
        if payout_blocked or early_stop:
            stopped_before_payout += 1
            dollar_protected += float(payout_ev.get("amount_usd") or 0.0)
            first_alert = next(
                (
                    e
                    for e in grp_evs
                    if dec_by_eid.get(e["event_id"], {}).get("action") in ("step_up", "block")
                ),
                payout_ev,
            )
            lead_steps_list.append(max(0, int(first_alert["seq"]) - stage1_seq))

    false_blocks = sum(
        1
        for d in decision_records
        if d.get("action") == "block" and d.get("benign_group") is not None
    )

    total_decisions = len(decision_records)
    trace_cov = round(100.0 * traced_decisions / total_decisions, 2) if total_decisions else 0.0
    sorted_lat = sorted(latencies_ms) if latencies_ms else [0.0]
    p50 = sorted_lat[int(0.50 * (len(sorted_lat) - 1))]
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))]

    return {
        "seed": seed,
        "arm": arm,
        "events": len(events),
        "planted_atos": len(planted_groups),
        "stopped_before_payout": stopped_before_payout,
        "dollar_protected": round(dollar_protected, 2),
        "false_alerts": false_alerts,
        "false_blocks": false_blocks,
        "lead_steps_median": round(float(statistics.median(lead_steps_list)), 2) if lead_steps_list else 0.0,
        "lead_steps_mean": round(float(statistics.mean(lead_steps_list)), 2) if lead_steps_list else 0.0,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cache_read_tokens": cache_read_tokens,
        "cost_usd": None,
        "latency_p50_ms": round(p50, 3),
        "latency_p95_ms": round(p95, 3),
        "trace_coverage_pct": trace_cov,
        "gate_allows": gate_allows,
        "gate_denies": gate_denies,
        "restores": restores,
        "patterns_promoted": patterns_promoted,
        "patterns_superseded": patterns_superseded,
        "poison_accepted": poison_accepted,
    }


def run(
    arm: str,
    seed: int,
    events_path: Path | str,
    *,
    db: Database,
    adapter: MekoAdapter | None = None,
    work_dir: Path | None = None,
    crash_at: int | None = None,
    resume: bool = False,
    emit_artifacts: bool = True,
    quota: QuotaLedger | None = None,
) -> RunResult:
    """Execute one (arm, seed) stream deterministically."""
    if arm not in ("A", "B", "C"):
        raise ValueError(f"Unsupported arm: {arm!r}")

    cfg = load_config_json()
    ev_path = Path(events_path)
    raw_bytes = ev_path.read_bytes()
    ev_sha = sha256_bytes(raw_bytes)
    events = load_jsonl(ev_path)
    events.sort(key=lambda e: int(e["seq"]))

    env_crash = os.getenv("ATO_CRASH_AT", "").strip()
    effective_crash = crash_at if crash_at is not None else (int(env_crash) if env_crash else None)

    run_key = f"{arm}:{seed}"
    owns_adapter = False
    if adapter is None:
        local_dir = (work_dir or Path("data/local")) / f"run_{arm}_{seed}"
        adapter = LocalMekoAdapter(local_dir, quota=quota)
        owns_adapter = True

    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    egap = EGAPGate(
        db=db,
        lineage=lineage,
        tombstones=tombstones,
        ts_window_min=int(cfg["gate_ts_window_min"]),
    )
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    revocation = RevocationManager(
        db=db,
        lineage=lineage,
        tombstones=tombstones,
        approval_ttl_min=int(cfg["approval_ttl_min"]),
    )
    llm = get_llm()

    signals_dp = adapter.datapack_create("signals", mode="standard")
    patterns_dp = adapter.datapack_create("patterns", mode="standard")

    ctx = AgentContext(
        db=db,
        adapter=adapter,
        lineage=lineage,
        bpv=bpv,
        revocation=revocation,
        llm=llm,
        signals_dp_id=signals_dp,
        patterns_dp_id=patterns_dp,
        cfg=cfg,
        arm=arm,
        seed=seed,
    )

    agents = {
        "login": LoginAgent(),
        "device": DeviceAgent(),
        "support": SupportAgent(),
        "transaction": TransactionAgent(),
    }
    investigator = LeadInvestigator()

    # Load all events for this seed into SQL (idempotent ON CONFLICT DO NOTHING)
    db.insert_events(events)

    start_seq = 0
    decision_records: list[dict[str, Any]] = []
    trace_cards: list[dict[str, Any]] = []
    warnings: list[str] = []
    false_alerts = 0
    gate_allows = 0
    gate_denies = 0
    traced_decisions = 0
    latencies_ms: list[float] = []
    conv_id: str | None = None

    if resume:
        cp = _load_checkpoint(db, run_key)
        if cp is not None:
            st = cp["state"]
            if st.get("events_sha256") != ev_sha:
                raise ValueError(
                    f"Checkpoint events_sha256 mismatch for {run_key}: "
                    f"{st.get('events_sha256')} != {ev_sha}"
                )
            start_seq = int(cp["last_seq"])
            ctx.active_signals_by_account = st.get("active_signals_by_account", {})
            ctx.active_signals_by_device = st.get("active_signals_by_device", {})
            decision_records = st.get("decision_records", [])
            false_alerts = int(st.get("false_alerts", 0))
            gate_allows = int(st.get("gate_allows", 0))
            gate_denies = int(st.get("gate_denies", 0))
            traced_decisions = int(st.get("traced_decisions", 0))
            lineage.log(
                trace_id=trace_id(arm, seed, start_seq),
                actor="pipeline",
                action="resume",
                ref_type="event",
                ref_id=str(start_seq),
                detail={"run_key": run_key, "resumed_from": start_seq, "events_sha256": ev_sha},
            )

    if arm in ("B", "C") and emit_artifacts:
        conv_id = adapter.conversation_create(signals_dp, f"case:{seed}")
        msg_text = f"run_start arm={arm} seed={seed} sha256={ev_sha[:12]}"
        adapter.conversation_add_message(conv_id, "system", msg_text)
        # meko-skills #17: read-after-write verification
        msgs = adapter.conversation_get(conv_id)
        if not any(m.text == msg_text for m in msgs):
            warnings.append("conversation_read_after_write_miss")
            lineage.log(
                trace_id=trace_id(arm, seed, 0),
                actor="pipeline",
                action="trace_emit",
                outcome="error",
                detail={"checkpoint_mirror": msg_text, "warn": "conv_raw_miss"},
            )

    checkpoint_every = int(cfg.get("checkpoint_every", 50))
    ev_by_id = {e["event_id"]: e for e in events}

    for event in events:
        seq = int(event["seq"])
        if seq <= start_seq:
            continue

        t_start = time.perf_counter()
        trc_id = trace_id(arm, seed, seq)
        new_sig_ids: list[str] = []
        new_mem_ids: list[str] = []

        if arm in ("B", "C"):
            agent = agents[event["channel"]]
            signals = agent.on_event(event, ctx, trc_id)
            for sig in signals:
                if arm == "B":
                    # Arm B has NO gate — writes directly to single datapack
                    mem_id = adapter.memory_add(
                        signals_dp,
                        sig.text,
                        kind=sig.kind,
                        tags=[sig.kind.lower(), sig.agent, sig.account_id],
                        evidence=sig.event_ids,
                    )
                    new_mem_ids.append(mem_id)
                    sig_entry = {
                        "signal_id": mem_id,
                        "memory_id": mem_id,
                        "kind": sig.kind,
                        "text": sig.text,
                        "event_ids": sig.event_ids,
                        "ts": sig.ts,
                        "agent": sig.agent,
                        "account_id": sig.account_id,
                    }
                    ctx.active_signals_by_account.setdefault(sig.account_id, []).append(sig_entry)
                else:
                    res = egap.gate_add_signal(
                        adapter,
                        kind=sig.kind,
                        text=sig.text,
                        event_ids=sig.event_ids,
                        ts=sig.ts,
                        agent=sig.agent,
                        trace_id=trc_id,
                        datapack_id=signals_dp,
                        seed=seed,
                    )
                    if res.allowed and res.memory_id:
                        gate_allows += 1
                        new_sig_ids.append(res.signal_id or "")
                        new_mem_ids.append(res.memory_id)
                        sig_entry = {
                            "signal_id": res.signal_id,
                            "memory_id": res.memory_id,
                            "kind": sig.kind,
                            "text": sig.text,
                            "event_ids": sig.event_ids,
                            "ts": sig.ts,
                            "agent": sig.agent,
                            "account_id": sig.account_id,
                        }
                        ctx.active_signals_by_account.setdefault(sig.account_id, []).append(sig_entry)
                        if sig.kind == "DEVICE_ANOMALY" and event.get("device_id"):
                            ctx.active_signals_by_device.setdefault(event["device_id"], []).append(sig_entry)
                        if all(
                            ev_by_id.get(eid, {}).get("benign_group") is not None
                            for eid in sig.event_ids
                        ):
                            false_alerts += 1
                    else:
                        gate_denies += 1

        decision = investigator.adjudicate(
            event, ctx, new_signal_ids=new_sig_ids, new_memory_ids=new_mem_ids
        )
        card = _decision_to_card(decision, event, arm)
        if emit_artifacts and (decision.action != "allow" or seq % 20 == 0):
            adapter.trace_emit(patterns_dp if arm == "C" else signals_dp, card)
        lineage.log(
            trace_id=decision.trace_id,
            decision_id=decision.decision_id,
            actor="lead_investigator",
            action="trace_emit",
            ref_type="artifact",
            ref_id=card["artifact_id"],
            detail={"action": decision.action, "seq": seq},
        )
        traced_decisions += 1

        rec = {
            "decision_id": decision.decision_id,
            "trace_id": decision.trace_id,
            "event_id": decision.event_id,
            "seq": seq,
            "action": decision.action,
            "planted_group": event.get("planted_group"),
            "benign_group": event.get("benign_group"),
            "group": event.get("planted_group") or event.get("benign_group") or "",
            "lead_steps": 0,
        }
        decision_records.append(rec)
        if decision.action != "allow" or (len(trace_cards) < 60 and seq % 25 == 0):
            trace_cards.append(card)

        latencies_ms.append((time.perf_counter() - t_start) * 1000.0)

        if seq % checkpoint_every == 0:
            _save_checkpoint(
                db,
                lineage,
                run_key,
                seq,
                {
                    "events_sha256": ev_sha,
                    "active_signals_by_account": ctx.active_signals_by_account,
                    "active_signals_by_device": ctx.active_signals_by_device,
                    "decision_records": decision_records,
                    "false_alerts": false_alerts,
                    "gate_allows": gate_allows,
                    "gate_denies": gate_denies,
                    "traced_decisions": traced_decisions,
                },
                seed,
                arm,
            )

        if effective_crash is not None and seq == effective_crash:
            _save_checkpoint(
                db,
                lineage,
                run_key,
                seq,
                {
                    "events_sha256": ev_sha,
                    "active_signals_by_account": ctx.active_signals_by_account,
                    "active_signals_by_device": ctx.active_signals_by_device,
                    "decision_records": decision_records,
                    "false_alerts": false_alerts,
                    "gate_allows": gate_allows,
                    "gate_denies": gate_denies,
                    "traced_decisions": traced_decisions,
                },
                seed,
                arm,
            )
            raise KeyboardInterrupt(f"Injected crash at seq={seq} (ATO_CRASH_AT)")

    metrics = _compute_metrics(
        arm=arm,
        seed=seed,
        events=events,
        decision_records=decision_records,
        false_alerts=false_alerts,
        gate_allows=gate_allows,
        gate_denies=gate_denies,
        restores=0,
        patterns_promoted=0,
        patterns_superseded=0,
        poison_accepted=0,
        traced_decisions=traced_decisions,
        latencies_ms=latencies_ms,
    )

    if owns_adapter and hasattr(adapter, "close"):
        adapter.close()

    return RunResult(
        arm=arm,
        seed=seed,
        events_count=len(events),
        events_sha256=ev_sha,
        metrics=metrics,
        decisions=decision_records,
        trace_cards=trace_cards,
        warnings=warnings,
    )
