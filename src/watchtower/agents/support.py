"""Support Agent — owns Q3 reset chain (channel='support')."""

from __future__ import annotations

from typing import Any

from watchtower.agents.base import AgentContext, Signal, format_signal_text


class SupportAgent:
    name = "support_agent"
    channel = "support"

    def on_event(self, event: dict[str, Any], ctx: AgentContext, trace_id: str) -> list[Signal]:
        aid = event["account_id"]
        ts = event["ts"]
        win = int(ctx.cfg["reset_window_min"])
        kw_win = int(ctx.cfg["support_keyword_window_min"])
        keywords = [k.lower() for k in ctx.cfg["support_keywords"]]
        signals: list[Signal] = []

        if event["event_type"] == "support_contact":
            body = str(event.get("payload_text") or "").lower()
            matched_kw = [k for k in keywords if k in body]
            if matched_kw:
                # Only escalate if combined with another channel or reset activity
                eids = [event["event_id"]]
                text = format_signal_text(
                    kind="SUPPORT_RISK",
                    account_id=aid,
                    human_fact=f"support_contact matched takeover keywords {matched_kw}",
                    event_ids=eids,
                    window=f"{kw_win}m",
                )
                signals.append(
                    Signal(
                        kind="SUPPORT_RISK",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{kw_win}m",
                    )
                )

        elif event["event_type"] in ("password_reset_request", "password_reset_confirm"):
            res = ctx.db.q3_reset_chain(aid, ts, window_min=win)
            ctx.lineage.log(
                trace_id=trace_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q3_reset_chain",
                detail={"query": "q3", "params": {"aid": aid, "ts": ts}, "rows": 1, "result": res},
            )
            ctx.sql_cache.append({"query": "q3_reset_chain", "result": res, "event_id": event["event_id"]})
            recent_support = ctx.db.recent_events_for_account(
                aid, ts, kw_win, event_types=["support_contact", "support_verification"]
            )
            kw_hit = any(
                any(k in str(r.get("payload_text") or "").lower() for k in keywords)
                for r in recent_support
            )
            prior_other_channels = {
                s["agent"] for s in ctx.active_signals_by_account.get(aid, []) if s["agent"] != self.name
            }
            if res["resets_1h"] >= 1 and (kw_hit or prior_other_channels):
                eids = [event["event_id"]]
                text = format_signal_text(
                    kind="SUPPORT_RISK",
                    account_id=aid,
                    human_fact=f"{event['event_type']} with resets_1h={res['resets_1h']} kw_hit={kw_hit} prior_agents={sorted(prior_other_channels)}",
                    event_ids=eids,
                    window=f"{win}m",
                )
                signals.append(
                    Signal(
                        kind="SUPPORT_RISK",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{win}m",
                    )
                )
        return signals
