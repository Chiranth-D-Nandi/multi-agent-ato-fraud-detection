"""Interactive Attack-Chain Graph builder (Prompt 13 P2)."""

from __future__ import annotations

from typing import Any

from watchtower.web.agent_lab import load_replay_data
from watchtower.web.live import get_live_engine


def _add_node(nodes: dict[str, dict[str, Any]], node_id: str, node_type: str, label: str, col: int, records: list[dict[str, Any]] | None = None) -> None:
    if node_id not in nodes:
        nodes[node_id] = {
            "id": node_id,
            "type": node_type,
            "label": label,
            "col": col,
            "records": list(records or []),
        }
    elif records:
        nodes[node_id]["records"].extend(records)


def build_case_graph(account: str) -> dict[str, Any]:
    """Build a typed node-edge attack-chain graph from live and replay stores."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()
    source = "replay"

    def _add_edge(src: str, dst: str, etype: str, evidence: str) -> None:
        key = (src, dst, etype)
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append({"source": src, "target": dst, "type": etype, "evidence": evidence})

    acct_nid = f"acct:{account}"
    _add_node(nodes, acct_nid, "account", account, col=0)

    # 1. Check live engine events first
    snap = get_live_engine().snapshot()
    live_hits = [ev for ev in snap.get("recent_events", []) if ev.get("account") == account]
    if live_hits:
        source = "live"
        for ev in live_hits:
            if ev.get("device"):
                dnid = f"dev:{ev['device']}"
                _add_node(nodes, dnid, "device", str(ev["device"]), col=1, records=[ev])
                _add_edge(acct_nid, dnid, "attempted_by", f"amount=${ev.get('amount', 0)}")
            if ev.get("geo"):
                gnid = f"geo:{ev['geo']}"
                _add_node(nodes, gnid, "geo", str(ev["geo"]), col=1, records=[ev])
                _add_edge(acct_nid, gnid, "attempted_by", f"geo={ev['geo']}")
            dec_nid = f"dec:{ev['id']}"
            _add_node(nodes, dec_nid, "decision", f"{ev['verdict']} ${ev.get('amount', 0)}", col=4, records=[ev])
            for ag_name in ev.get("caught_by") or ["Lead Investigator"]:
                anid = f"agent:{ag_name}"
                _add_node(nodes, anid, "agent", ag_name, col=2, records=[ev])
                _add_edge(acct_nid, anid, "flagged_by", str(ev.get("one_sentence") or ev["verdict"]))
                _add_edge(anid, dec_nid, "decided", f"verdict={ev['verdict']}")
                sig_nid = f"sig:{ev['id']}:{ag_name}"
                _add_node(nodes, sig_nid, "signal", f"{ag_name} clue", col=3, records=[ev])
                _add_edge(anid, sig_nid, "wrote_signal", str(ev.get("human_evidence") or []))
                _add_edge(sig_nid, dec_nid, "matched_pattern", f"score={ev.get('score', 0)}")

    # 2. Check replay scenarios (covers S1..S9 seeded accounts such as acct_0001)
    replay = load_replay_data()
    for sc in replay.get("scenarios", []):
        for ev in sc.get("events", []):
            if ev.get("account_id") != account:
                continue
            if ev.get("device_id"):
                dnid = f"dev:{ev['device_id']}"
                _add_node(nodes, dnid, "device", str(ev["device_id"]), col=1, records=[ev])
                _add_edge(acct_nid, dnid, "attempted_by", f"{ev.get('event_type')} ({ev.get('event_id')})")
            if ev.get("geo"):
                gnid = f"geo:{ev['geo']}"
                _add_node(nodes, gnid, "geo", str(ev["geo"]), col=1, records=[ev])
                _add_edge(acct_nid, gnid, "attempted_by", f"geo={ev['geo']} ({ev.get('event_id')})")
        for card in sc.get("cards", []):
            acct_match = card.get("account_id") == account or any(account in str(c) for c in card.get("claims", []))
            if not acct_match:
                continue
            dec_id = str(card.get("decision_id") or "")
            dec_nid = f"dec:{dec_id}"
            action = str(card.get("action") or "ALLOW").upper()
            _add_node(nodes, dec_nid, "decision", f"{action} ({dec_id})", col=4, records=[card])
            # Extract agents from claims or channels
            agents_seen: set[str] = set()
            for ch in card.get("channels_triggered") or card.get("agents") or []:
                agents_seen.add(str(ch))
            for cl in card.get("claims") or []:
                low = str(cl).lower()
                for cand in ("login_agent", "device_agent", "support_agent", "transaction_agent"):
                    if cand in low:
                        agents_seen.add(cand)
            if not agents_seen:
                agents_seen.add("lead_investigator")
            for ag in sorted(agents_seen):
                anid = f"agent:{ag}"
                _add_node(nodes, anid, "agent", ag, col=2, records=[card])
                _add_edge(acct_nid, anid, "flagged_by", str(card.get("primary_reason") or action))
                _add_edge(anid, dec_nid, "decided", f"action={action}")
            for mid in (card.get("memory_ids") or [])[:5]:
                mnid = f"mem:{mid}"
                _add_node(nodes, mnid, "memory", str(mid), col=3, records=[{"memory_id": mid, "decision_id": dec_id}])
                _add_edge(mnid, dec_nid, "matched_pattern", f"memory_id={mid}")

    node_list = list(nodes.values())
    counts: dict[str, int] = {}
    for n in node_list:
        counts[n["type"]] = counts.get(n["type"], 0) + 1

    return {
        "account": account,
        "source": source,
        "nodes": node_list,
        "edges": edges,
        "node_type_counts": counts,
    }
