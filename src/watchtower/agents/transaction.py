"""Transaction Agent — owns Q4 transaction velocity (channel='transaction')."""

from __future__ import annotations

from typing import Any

from watchtower.agents.base import AgentContext, Signal, format_signal_text


class TransactionAgent:
    name = "transaction_agent"
    channel = "transaction"

    def on_event(self, event: dict[str, Any], ctx: AgentContext, trace_id: str) -> list[Signal]:
        aid = event["account_id"]
        ts = event["ts"]
        win = int(ctx.cfg["small_txn_window_min"])
        thresh = int(ctx.cfg["small_txn_threshold"])
        signals: list[Signal] = []

        if event["event_type"] == "payout_attempt":
            res = ctx.db.q4_txn_velocity(aid, ts, window_min=win)
            ctx.lineage.log(
                trace_id=trace_id,
                actor=self.name,
                action="sql_query",
                ref_type="sql",
                ref_id="q4_txn_velocity",
                detail={"query": "q4", "params": {"aid": aid, "ts": ts}, "rows": 1, "result": res},
            )
            ctx.sql_cache.append({"query": "q4_txn_velocity", "result": res, "event_id": event["event_id"]})
            prior_agents = {
                s["agent"] for s in ctx.active_signals_by_account.get(aid, []) if s["agent"] != self.name
            }
            if res["small_txns_30m"] >= thresh or prior_agents:
                recent_txns = ctx.db.recent_events_for_account(
                    aid, ts, win, event_types=["small_txn", "txn_attempt"]
                )
                eids = [r["event_id"] for r in recent_txns[-4:]] + [event["event_id"]]
                eids = eids[-5:]
                text = format_signal_text(
                    kind="TXN_ANOMALY",
                    account_id=aid,
                    human_fact=f"payout_attempt=${event.get('amount_usd') or 0:.2f} after {res['small_txns_30m']} small_txns in {win}m",
                    event_ids=eids,
                    window=f"{win}m",
                )
                signals.append(
                    Signal(
                        kind="TXN_ANOMALY",
                        text=text,
                        event_ids=eids,
                        ts=ts,
                        agent=self.name,
                        account_id=aid,
                        window=f"{win}m",
                    )
                )
        return signals
