"""Dimensions 5, 6, 7: Causal DAG tracing, context-rot/Pareto routing, MCP federation."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from watchtower.core100x.contracts import ContextItem, ContextPack, DecisionNode


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 4)
    return round(s[f] + (s[c] - s[f]) * (k - f), 4)


# MVP 41, 42, 43, 44, 45, 46, 48, 50: Causal DAG & Time-Travel Replay
class CausalDAG:
    def __init__(self, case_id: str) -> None:
        self.case_id = case_id
        self.nodes: dict[str, DecisionNode] = {}
        self.order: list[str] = []
        self.checkpoints: dict[str, str] = {}
        self.forks: dict[str, dict[str, Any]] = {}

    def add_node(self, node: DecisionNode) -> None:
        self.nodes[node.id] = node
        if node.id not in self.order:
            self.order.append(node.id)

    def checkpoint(self, name: str) -> str:
        payload = json.dumps(
            [self.nodes[nid].to_dict() for nid in self.order],
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        self.checkpoints[name] = payload
        return digest

    # MVP 42: One-Click Deterministic Replay
    def replay_checkpoint(self, name: str) -> tuple[bool, list[dict[str, Any]]]:
        raw = self.checkpoints[name]
        replayed = json.loads(raw)
        current = [self.nodes[nid].to_dict() for nid in self.order]
        return replayed == current, replayed

    # MVP 43: Fork-and-Rerun Counterfactuals
    def fork_and_rerun(self, fork_node_id: str, override_latency_ms: float, override_tokens: int) -> dict[str, Any]:
        orig = self.nodes[fork_node_id]
        fork_id = f"fork_{fork_node_id}"
        self.forks[fork_id] = {
            "node_id": fork_node_id,
            "orig_latency_ms": orig.latencyMs,
            "new_latency_ms": override_latency_ms,
            "delta_latency_ms": round(override_latency_ms - orig.latencyMs, 4),
            "orig_tokens": orig.tokens,
            "new_tokens": override_tokens,
            "delta_tokens": override_tokens - orig.tokens,
        }
        return self.forks[fork_id]

    # MVP 44: Plain-English Audit Narrative
    def plain_english_narrative(self) -> str:
        if not self.order:
            return f"Case {self.case_id} has no recorded steps yet."
        agents = sorted({self.nodes[n].agent for n in self.order})
        total_ms = round(sum(self.nodes[n].latencyMs for n in self.order), 2)
        total_tok = sum(self.nodes[n].tokens for n in self.order)
        return (
            f"Case {self.case_id} executed {len(self.order)} causal steps across "
            f"{', '.join(agents)} in {total_ms} ms using {total_tok} tokens."
        )

    # MVP 45: Missing-Context Explainer
    def explain_missing_context(self, required_kinds: set[str]) -> list[str]:
        present = {self.nodes[n].kind for n in self.order}
        return sorted(required_kinds - present)

    # MVP 46: Trace Scrubber UI step diffs
    def scrub_steps(self) -> list[dict[str, Any]]:
        cum_tokens = 0
        cum_ms = 0.0
        steps: list[dict[str, Any]] = []
        for idx, nid in enumerate(self.order, start=1):
            n = self.nodes[nid]
            cum_tokens += n.tokens
            cum_ms += n.latencyMs
            steps.append(
                {
                    "step": idx,
                    "node_id": n.id,
                    "kind": n.kind,
                    "agent": n.agent,
                    "cum_tokens": cum_tokens,
                    "cum_latency_ms": round(cum_ms, 2),
                }
            )
        return steps

    # MVP 48: Decision Latency Attribution (p50/p95/p99)
    def latency_summary(self) -> dict[str, float]:
        vals = [self.nodes[n].latencyMs for n in self.order]
        return {
            "p50": _percentile(vals, 50),
            "p95": _percentile(vals, 95),
            "p99": _percentile(vals, 99),
        }

    # MVP 50: Judge 2-Minute Explainer
    def judge_two_minute_card(self, action: str, reason: str) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "action": action,
            "one_sentence": f"We {action} because {reason}.",
            "steps": len(self.order),
            "latency": self.latency_summary(),
            "narrative": self.plain_english_narrative(),
        }


# MVP 51, 52, 53, 54, 55, 58, 60: Context-Rot Defense & Pareto Routing
def compute_rot_score(*, staleness: float, redundancy: float, irrelevance: float) -> float:
    s = max(0.0, min(1.0, staleness))
    r = max(0.0, min(1.0, redundancy))
    i = max(0.0, min(1.0, irrelevance))
    return round(s * 0.4 + r * 0.3 + i * 0.3, 4)


def relevance_gated_compaction(
    pack: ContextPack,
    *,
    rot_threshold: float = 0.55,
    min_score: float = 0.50,
) -> tuple[ContextPack, bool]:
    if pack.rotScore < rot_threshold:
        return pack, False
    kept = [it for it in pack.items if it.score >= min_score]
    new_rot = round(max(0.0, pack.rotScore * (len(kept) / max(1, len(pack.items))) * 0.6), 4)
    return ContextPack(caseId=pack.caseId, role=pack.role, items=kept, rotScore=new_rot), True


def pareto_route(complexity: float, max_cost_usd: float) -> dict[str, Any]:
    candidates = [
        {"model": "deterministic_sql", "cost_usd": 0.0, "quality": 0.88},
        {"model": "compact_reranker", "cost_usd": 0.002, "quality": 0.93},
        {"model": "full_hybrid", "cost_usd": 0.010, "quality": 0.96},
    ]
    affordable = [c for c in candidates if c["cost_usd"] <= max_cost_usd]
    if not affordable:
        return candidates[0]
    if complexity < 0.4:
        return affordable[0]
    return max(affordable, key=lambda c: c["quality"])


def token_savings_leaderboard(stateless_tokens: int, vector_tokens: int, full_tokens: int) -> dict[str, Any]:
    return {
        "stateless": stateless_tokens,
        "vector_only": vector_tokens,
        "full_watchtower": full_tokens,
        "savings_vs_vector_pct": round((1.0 - full_tokens / max(1, vector_tokens)) * 100.0, 2),
    }


def cost_per_decision_report(total_cost_usd: float, blocked_frauds: int) -> dict[str, float]:
    return {
        "total_cost_usd": round(total_cost_usd, 6),
        "blocked_frauds": float(blocked_frauds),
        "usd_per_blocked_fraud": round(total_cost_usd / max(1, blocked_frauds), 6),
    }


def quality_loss_check(baseline_scores: list[float], routed_scores: list[float]) -> dict[str, float]:
    b_mean = sum(baseline_scores) / max(1, len(baseline_scores))
    r_mean = sum(routed_scores) / max(1, len(routed_scores))
    return {"baseline_mean": round(b_mean, 4), "routed_mean": round(r_mean, 4), "delta": round(r_mean - b_mean, 4)}


# MVP 61, 62, 63, 66, 68, 70: Heterogeneous Multi-Client MCP Federation
@dataclass
class MCPClientEntry:
    client_id: str
    framework: str  # e.g. "langgraph", "autogen", "crewai"
    role: str
    connected_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class FederationHub:
    def __init__(self) -> None:
        self.clients: dict[str, MCPClientEntry] = {}
        self.handshakes: list[dict[str, Any]] = []
        self.shared_writes: list[dict[str, Any]] = []
        self.conflicts: list[dict[str, Any]] = []

    def register_client(self, client_id: str, framework: str, role: str) -> MCPClientEntry:
        entry = MCPClientEntry(client_id=client_id, framework=framework, role=role)
        self.clients[client_id] = entry
        return entry

    def a2a_handshake(self, sender_id: str, receiver_id: str, pack: ContextPack) -> dict[str, Any]:
        hs = {
            "sender": sender_id,
            "receiver": receiver_id,
            "case_id": pack.caseId,
            "items_transferred": len(pack.items),
            "ts": datetime.now(UTC).isoformat(),
        }
        self.handshakes.append(hs)
        return hs

    def write_shared_fact(self, client_id: str, subject: str, value: str) -> dict[str, Any]:
        existing = [w for w in self.shared_writes if w["subject"] == subject and w["value"] != value]
        status = "conflict_queued" if existing else "accepted"
        rec = {"client_id": client_id, "subject": subject, "value": value, "status": status, "ts": datetime.now(UTC).isoformat()}
        self.shared_writes.append(rec)
        if existing:
            self.conflicts.append({"subject": subject, "values": [existing[0]["value"], value], "clients": [existing[0]["client_id"], client_id]})
        return rec

    def replay_session(self) -> dict[str, Any]:
        return {
            "clients": list(self.clients.keys()),
            "frameworks": sorted({c.framework for c in self.clients.values()}),
            "handshakes": list(self.handshakes),
            "writes": list(self.shared_writes),
            "conflicts": list(self.conflicts),
        }

    def export_audit_json(self) -> str:
        return json.dumps(self.replay_session(), sort_keys=True, indent=2)


def build_sample_context_item(ref: str, score: float, provenance: str = "sql") -> ContextItem:
    return ContextItem(kind="memory", ref=ref, score=score, provenance=provenance)
