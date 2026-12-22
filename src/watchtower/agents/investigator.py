"""Lead Investigator — composite cross-channel adjudication and Q6 pattern recall."""

from __future__ import annotations

import re
from typing import Any

from watchtower.agents.base import AgentContext, Decision
from watchtower.db import parse_iso
from watchtower.ids import decision_id, trace_id

WORD_RE = re.compile(r"[a-z0-9_]+")
META_TAG_RE = re.compile(r"\[(?:P|valid_from|valid_to|superseded_by|evt)[:=][^\]]+\]")


def _keyword_overlap(a: str, b: str) -> float:
    clean_a = META_TAG_RE.sub(" ", a)
    clean_b = META_TAG_RE.sub(" ", b)
    sa = {w for w in WORD_RE.findall(clean_a.lower()) if len(w) > 2}
    sb = {w for w in WORD_RE.findall(clean_b.lower()) if len(w) > 2}
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / min(len(sa), len(sb))


class LeadInvestigator:
    name = "lead_investigator"

    def adjudicate(
        self,
        event: dict[str, Any],
        ctx: AgentContext,
        *,
        new_signal_ids: list[str] | None = None,
        new_memory_ids: list[str] | None = None,
    ) -> Decision:
        aid = event["account_id"]
        did = event.get("device_id")
        ts = event["ts"]
        seq = int(event["seq"])
        dec_id = decision_id(ctx.arm, ctx.seed, seq)
        trc_id = trace_id(ctx.arm, ctx.seed, seq)

        # Arm A: stateless per-event baseline (no memory, no cross-event SQL)
        # Contract §2.2: password_reset_confirm -> step_up (always), payout_attempt -> allow, else allow
        if ctx.arm == "A":
            if event["event_type"] == "password_reset_confirm":
                action = "step_up"
                reason = "stateless rule step-ups every password_reset_confirm"
                claims = [
                    "Event is password_reset_confirm.",
                    "Stateless baseline has no cross-channel history to distinguish legit vs attacker.",
                ]
            else:
                action = "allow"
                reason = "no stateless single-event rule fired"
                claims = [f"Event type {event['event_type']} allowed without history."]
            return Decision(
                decision_id=dec_id,
                trace_id=trc_id,
                event_id=event["event_id"],
                seq=seq,
                account_id=aid,
                action=action,
                primary_reason=reason,
                channels_triggered=[event["channel"]] if action != "allow" else [],
                evidence_event_ids=[event["event_id"]],
                memory_ids=[],
                sql_checks=[],
                matched_pattern_ids=[],
                summary=f"We {action.upper()} because {reason}; 1 piece of evidence supports this.",
                claims=claims,
            )

        # Arm B: vector-only memory (no velocity SQL, no patterns datapack, no gate)
        if ctx.arm == "B":
            hits = ctx.adapter.memory_search(
                ctx.signals_dp_id,
                f"{aid} {event['event_type']} {event.get('payload_text') or ''}",
                top_k=5,
                hybrid=False,
            )
            ctx.lineage.log(
                trace_id=trc_id,
                decision_id=dec_id,
                actor=self.name,
                action="memory_search",
                ref_type="datapack",
                ref_id=ctx.signals_dp_id,
                detail={"hits": len(hits), "arm": "B"},
            )
            relevant = [h for h in hits if aid in h.text]
            kinds = {h.kind for h in relevant}
            mem_ids = [h.memory_id for h in relevant]
            if event["event_type"] == "payout_attempt" and len(kinds) >= 2:
                action = "block"
                reason = f"vector-only memory recalled {len(kinds)} signal kinds for {aid}"
            elif len(kinds) >= 2:
                action = "step_up"
                reason = f"vector-only memory recalled {len(kinds)} signal kinds for {aid}"
            else:
                action = "allow"
                reason = "insufficient vector-only signal recall"
            return Decision(
                decision_id=dec_id,
                trace_id=trc_id,
                event_id=event["event_id"],
                seq=seq,
                account_id=aid,
                action=action,
                primary_reason=reason,
                channels_triggered=sorted(kinds),
                evidence_event_ids=[event["event_id"]],
                memory_ids=mem_ids,
                sql_checks=[],
                matched_pattern_ids=[],
                summary=f"We {action.upper()} because {reason}; {len(mem_ids) + 1} pieces of evidence support this.",
                claims=[reason, f"Vector search returned {len(relevant)} matching account signals."],
            )

        # Arm C: Full ATO Watchtower (multi-channel correlation + SQL Q6 + BPV + revocation)
        ev_dt = parse_iso(ts)
        # Allow a 6h correlation window for slow-burn takeovers while keeping Q1..Q5 tight
        acct_sigs = list(ctx.active_signals_by_account.get(aid, []))
        dev_sigs = [
            s
            for s in ctx.active_signals_by_device.get(did or "", [])
            if s["kind"] == "DEVICE_ANOMALY"
        ]
        combined = acct_sigs + [s for s in dev_sigs if s["memory_id"] not in {x["memory_id"] for x in acct_sigs}]
        recent_sigs = [
            s
            for s in combined
            if abs((ev_dt - parse_iso(s["ts"])).total_seconds()) <= 7 * 3600
        ]
        agents_seen = sorted({s["agent"] for s in recent_sigs})
        kinds_seen = sorted({s["kind"] for s in recent_sigs})
        mem_ids = [s["memory_id"] for s in recent_sigs]
        ev_ids = list(dict.fromkeys([event["event_id"]] + [eid for s in recent_sigs for eid in s["event_ids"]]))

        # Q6 live pattern recall (SQL authority + revocation filter)
        live_patterns = ctx.bpv.live_patterns(ts)
        revoked_ids = ctx.revocation.revoked_pattern_ids()
        live_patterns = [p for p in live_patterns if p["pattern_id"] not in revoked_ids]
        ctx.lineage.log(
            trace_id=trc_id,
            decision_id=dec_id,
            actor=self.name,
            action="sql_query",
            ref_type="sql",
            ref_id="q6_patterns_current",
            detail={"query": "q6", "rows": len(live_patterns)},
        )

        matched_patterns: list[str] = []
        sig_blob = " ".join(s["text"] for s in recent_sigs)
        overlap_thresh = float(ctx.cfg["pattern_keyword_overlap"])
        if sig_blob:
            for p in live_patterns:
                if _keyword_overlap(sig_blob, p["text"]) >= overlap_thresh:
                    matched_patterns.append(p["pattern_id"])

        step_up_n = int(ctx.cfg["composite_channels_step_up"])
        block_n = int(ctx.cfg["composite_channels_block"])

        n_agents = len(agents_seen)
        # Composite adjudication
        if (
            (n_agents >= block_n)
            or (matched_patterns and n_agents >= step_up_n)
            or (
                matched_patterns
                and n_agents >= 1
                and event["event_type"] in ("payout_attempt", "password_reset_confirm", "password_reset_request")
            )
        ):
            action = "block"
            if matched_patterns:
                reason = f"composite signals from {n_agents} agent(s) matched live pattern {matched_patterns[0]}"
            else:
                reason = f"composite risk across {n_agents} distinct agents ({', '.join(a.replace('_agent','') for a in agents_seen)})"
        elif n_agents >= step_up_n and event["event_type"] == "payout_attempt":
            # Stop payout attempts when >=2 distinct channels corroborated risk
            action = "block"
            reason = f"payout blocked after {n_agents} agents corroborated takeover signals ({', '.join(kinds_seen)})"
        elif n_agents >= step_up_n:
            action = "step_up"
            reason = f"{n_agents} distinct agents reported correlated signals ({', '.join(kinds_seen)})"
        else:
            action = "allow"
            reason = "no composite multi-channel takeover pattern detected"

        ev_count = len(ev_ids) + len(mem_ids) + (1 if matched_patterns else 0)
        summary = f"We {action.upper()} because {reason}; {ev_count} pieces of evidence support this."
        claims = [
            f"Decision: {action.upper()} on {event['event_type']} for {aid}.",
            f"Correlated agents: {', '.join(agents_seen) if agents_seen else 'none'}.",
            f"Signal kinds: {', '.join(kinds_seen) if kinds_seen else 'none'}.",
        ]
        if matched_patterns:
            claims.append(f"Matched live pattern(s): {', '.join(matched_patterns)}.")

        # Feature B: SQL fraud-ring linkage (evidence only; cached per 250-event bucket)
        bucket = seq // 250
        if bucket not in ctx.ring_cache:
            from watchtower.rings import find_rings

            all_rings = find_rings(ctx.db, ts=ts, min_accounts=3)
            ctx.ring_cache[bucket] = all_rings
            ctx.lineage.log(
                trace_id=trc_id,
                decision_id=dec_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q8_device_ring",
                detail={"query": "q8", "bucket": bucket, "rows": len(all_rings)},
            )
        matching_rings = [
            r
            for r in ctx.ring_cache[bucket]
            if aid in r.members or (did and r.key == did) or (event.get("ip") and r.key == event.get("ip"))
        ]
        ring_ids = [r.ring_id for r in matching_rings]
        rings_payload = [
            {
                "ring_id": r.ring_id,
                "kind": r.kind,
                "key": r.key,
                "accounts": r.accounts,
                "members": r.members,
                "first_seen": r.first_seen,
                "last_seen": r.last_seen,
                "sql_query": r.sql_query,
            }
            for r in matching_rings
        ]
        for r in matching_rings:
            claims.append(f"ring:{r.key} ({r.accounts} accounts)")

        # Feature C: Honest memory shortfall outcome (Arm C only)
        memory_shortfall = (len(recent_sigs) == 0) and (len(matched_patterns) == 0)
        if memory_shortfall:
            claims.append(
                "Memory shortfall: no shared signals or live patterns relevant here — "
                "decision rests on per-channel SQL checks or single-event rules."
            )
            summary = f"NO MEMORY HIT — We {action.upper()} because {reason}."
            ctx.lineage.log(
                trace_id=trc_id,
                decision_id=dec_id,
                actor=self.name,
                action="memory_search",
                outcome="ok",
                ref_type="datapack",
                ref_id=ctx.signals_dp_id,
                detail={"hits": 0, "shortfall": True, "scope": "signals+patterns"},
            )

        sql_checks = [c for c in ctx.sql_cache if c["event_id"] == event["event_id"]]
        return Decision(
            decision_id=dec_id,
            trace_id=trc_id,
            event_id=event["event_id"],
            seq=seq,
            account_id=aid,
            action=action,
            primary_reason=reason,
            channels_triggered=agents_seen,
            evidence_event_ids=ev_ids[:10],
            memory_ids=mem_ids[:10],
            sql_checks=sql_checks,
            matched_pattern_ids=matched_patterns,
            summary=summary,
            claims=claims,
            ring_ids=ring_ids,
            rings=rings_payload,
            memory_shortfall=memory_shortfall,
        )
