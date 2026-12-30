"""Device Agent: owns Q2 device fan-out and Q5 geo context (channel='device')."""

from __future__ import annotations

from typing import Any

from watchtower.agents.base import AgentContext, Signal, format_signal_text


class DeviceAgent:
    name = "device_agent"
    channel = "device"

    def on_event(self, event: dict[str, Any], ctx: AgentContext, trace_id: str) -> list[Signal]:
        aid = event["account_id"]
        did = event.get("device_id")
        ts = event["ts"]
        signals: list[Signal] = []

        if event["event_type"] == "new_device" and did:
            days = int(ctx.cfg["device_fanout_days"])
            fanout_thresh = int(ctx.cfg["device_fanout_accounts"])
            res = ctx.db.q2_device_fanout(did, ts, days=days)
            ctx.lineage.log(
                trace_id=trace_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q2_device_fanout",
                detail={"query": "q2", "params": {"did": did, "ts": ts}, "rows": 1, "result": res},
            )
            ctx.sql_cache.append({"query": "q2_device_fanout", "result": res, "event_id": event["event_id"]})
            if res["accounts_on_device"] >= fanout_thresh:
                dev_rows = ctx.db.recent_events_for_device(did, ts, days=days)
                # Keep max 5 unique event IDs from the same device
                eids = [r["event_id"] for r in dev_rows if r["event_type"] in ("new_device", "login_success")][-5:]
                if event["event_id"] not in eids:
                    eids = (eids + [event["event_id"]])[-5:]
                text = format_signal_text(
                    kind="DEVICE_ANOMALY",
                    account_id=aid,
                    human_fact=f"device {did} shared by {res['accounts_on_device']} accounts in {days}d",
                    event_ids=eids,
                    window=f"{days}d",
                )
                signals.append(
                    Signal(
                        kind="DEVICE_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{days}d",
                    )
                )
            else:
                # Pure behavioral check (no ground-truth label access): emit DEVICE_ANOMALY
                # on any new_device; single-channel signals alone never escalate to step_up/block.
                eids = [event["event_id"]]
                text = format_signal_text(
                    kind="DEVICE_ANOMALY",
                    account_id=aid,
                    human_fact=f"new_device {did} observed on account",
                    event_ids=eids,
                    window=f"{int(ctx.cfg.get('device_reset_window_min', 30))}m",
                )
                signals.append(
                    Signal(
                        kind="DEVICE_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window="30m",
                    )
                )

        if event["event_type"] == "geo_change":
            geo_win = int(ctx.cfg["geo_window_min"])
            rows = ctx.db.q5_geo_context(aid, ts)
            ctx.lineage.log(
                trace_id=trace_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q5_geo_context",
                detail={"query": "q5", "params": {"aid": aid, "ts": ts}, "rows": len(rows)},
            )
            ctx.sql_cache.append({"query": "q5_geo_context", "result": rows, "event_id": event["event_id"]})
            geos = {r.get("geo") for r in rows if r.get("geo")}
            # Check if account already has another anomalous channel signal (avoids benign travel FP)
            prior_channels = {s["agent"] for s in ctx.active_signals_by_account.get(aid, [])}
            # Phase B2: Haversine impossible travel (> 900 km/h between consecutive geo events)
            if len(rows) >= 2:
                from watchtower.web.overdrive import compute_impossible_travel

                prev_row = rows[-2] if rows[-1].get("event_id") == event.get("event_id") else rows[-1]
                it = compute_impossible_travel(prev_row, event)
                if it.get("flagged"):
                    eids = [event["event_id"]]
                    text = format_signal_text(
                        kind="IMPOSSIBLE_TRAVEL",
                        account_id=aid,
                        human_fact=(
                            f"impossible travel {it['from_geo']}->{it['to_geo']} "
                            f"({it['distance_km']} km at {it['speed_kmh']} km/h > {it['threshold_kmh']} km/h)"
                        ),
                        event_ids=eids,
                        window=f"{geo_win}m",
                    )
                    signals.append(
                        Signal(
                            kind="IMPOSSIBLE_TRAVEL",
                            text=text,
                            event_ids=eids,
                            ts=ts,
                            agent=self.name,
                            account_id=aid,
                            window=f"{geo_win}m",
                        )
                    )
            if len(geos) > 1 or prior_channels:
                eids = [event["event_id"]]
                text = format_signal_text(
                    kind="GEO_ANOMALY",
                    account_id=aid,
                    human_fact=f"geo_change to {event.get('geo')} across distinct locations {sorted(g for g in geos if g)}",
                    event_ids=eids,
                    window=f"{geo_win}m",
                )
                signals.append(
                    Signal(
                        kind="GEO_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{geo_win}m",
                    )
                )

        return signals
