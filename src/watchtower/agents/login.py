"""Login Agent — owns Q1 login velocity (channel='login')."""

from __future__ import annotations

from typing import Any

from watchtower.agents.base import AgentContext, Signal, format_signal_text


class LoginAgent:
    name = "login_agent"
    channel = "login"

    def on_event(self, event: dict[str, Any], ctx: AgentContext, trace_id: str) -> list[Signal]:
        aid = event["account_id"]
        ts = event["ts"]
        win = int(ctx.cfg["login_fail_window_min"])
        thresh = int(ctx.cfg["login_fail_threshold"])
        signals: list[Signal] = []

        if event["event_type"] == "login_fail":
            res = ctx.db.q1_login_velocity(aid, ts, window_min=win)
            ctx.lineage.log(
                trace_id=trace_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q1_login_velocity",
                detail={"query": "q1", "params": {"aid": aid, "ts": ts}, "rows": 1, "result": res},
            )
            ctx.sql_cache.append({"query": "q1_login_velocity", "result": res, "event_id": event["event_id"]})
            if res["fails_10m"] >= thresh:
                recent = ctx.db.recent_events_for_account(aid, ts, win, event_types=["login_fail"])
                eids = [r["event_id"] for r in recent[-5:]] or [event["event_id"]]
                text = format_signal_text(
                    kind="LOGIN_ANOMALY",
                    account_id=aid,
                    human_fact=f"{res['fails_10m']} failed logins within {win}m",
                    event_ids=eids,
                    window=f"{win}m",
                )
                signals.append(
                    Signal(
                        kind="LOGIN_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{win}m",
                    )
                )
        elif event["event_type"] == "login_success":
            # Check if this login follows a recent geo_change or shared device fan-out
            geo_win = int(ctx.cfg["geo_window_min"])
            recent = ctx.db.recent_events_for_account(aid, ts, geo_win)
            geos = {r.get("geo") for r in recent if r.get("geo")}
            if len(geos) > 1 or (event.get("device_id") and event.get("device_id") in ctx.active_signals_by_device):
                eids = [event["event_id"]]
                text = format_signal_text(
                    kind="LOGIN_ANOMALY",
                    account_id=aid,
                    human_fact=f"login_success from geo={event.get('geo')} with anomalous context",
                    event_ids=eids,
                    window=f"{geo_win}m",
                )
                signals.append(
                    Signal(
                        kind="LOGIN_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{geo_win}m",
                    )
                )
        return signals
