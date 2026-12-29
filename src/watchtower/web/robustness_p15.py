"""Prompt 15 Phase 6: Evasion-Cost Frontier & Verdict Perturbation Stability."""

from __future__ import annotations

import heapq
from typing import Any

from watchtower.core100x.domain_eval import detect_sim_swap_ato

# Explicit attacker manipulation costs (domain-grounded: SIM flip expensive, velocity cheap)
MANIPULATION_COSTS: dict[str, int] = {
    "sim_off": 10,
    "pattern_off": 6,
    "memory_off": 5,
    "new_device_off": 4,
    "vel_minus_1": 1,
    "vel_minus_2": 2,
    "vel_minus_3": 3,
}


def _eval_verdict(state: dict[str, Any]) -> dict[str, Any]:
    """Deterministic what-if verdict matching `run_whatif` / `detect_sim_swap_ato`."""
    sim_on = bool(state.get("sim_changed", True))
    dev_on = bool(state.get("new_device", True))
    vel = max(0, int(state.get("vel_5m", 3)))
    mem_on = bool(state.get("memory_active", True))
    pat_on = bool(state.get("patterns_on", True))

    if not mem_on:
        res = detect_sim_swap_ato(sim_changed=sim_on, vel_5m=vel, new_device=dev_on)
        verdict = "STEP_UP" if res["verdict"] == "BLOCK" else res["verdict"]
        return {"verdict": verdict, "score": res["score"]}
    res = detect_sim_swap_ato(sim_changed=sim_on, vel_5m=vel, new_device=dev_on)
    if not pat_on and res["verdict"] == "BLOCK":
        return {"verdict": "STEP_UP", "score": round(max(0.0, res["score"] - 0.12), 4)}
    return {"verdict": res["verdict"], "score": res["score"]}


def find_evasion_frontier(features: dict[str, Any], *, max_evals: int = 200) -> dict[str, Any]:
    """Uniform-cost (Dijkstra) search for minimal-cost manipulation sets flipping BLOCK->not-BLOCK."""
    base_state = {
        "sim_changed": bool(features.get("sim_changed", True)),
        "new_device": bool(features.get("new_device", True)),
        "vel_5m": max(0, min(10, int(features.get("vel_5m", 4)))),
        "memory_active": bool(features.get("memory_active", True)),
        "patterns_on": bool(features.get("patterns_on", True)),
    }
    base_res = _eval_verdict(base_state)
    if base_res["verdict"] != "BLOCK":
        return {
            "base_verdict": base_res["verdict"],
            "already_non_block": True,
            "evals": 1,
            "cheapest_evasion": None,
            "frontier": [],
            "costs": MANIPULATION_COSTS,
        }

    # Priority queue of (total_cost, step_count, actions_tuple, state_tuple)
    def _key(s: dict[str, Any]) -> tuple[Any, ...]:
        return (s["sim_changed"], s["new_device"], s["vel_5m"], s["memory_active"], s["patterns_on"])

    pq: list[tuple[int, int, tuple[str, ...], tuple[Any, ...]]] = [(0, 0, (), _key(base_state))]
    seen_cost: dict[tuple[Any, ...], int] = {_key(base_state): 0}
    frontier: list[dict[str, Any]] = []
    evals = 1

    while pq and evals < max_evals and len(frontier) < 6:
        cost, _steps, actions, st_tuple = heapq.heappop(pq)
        sim_c, dev_c, vel_c, mem_c, pat_c = st_tuple
        cur = {"sim_changed": sim_c, "new_device": dev_c, "vel_5m": vel_c, "memory_active": mem_c, "patterns_on": pat_c}

        if actions:
            res = _eval_verdict(cur)
            evals += 1
            if res["verdict"] != "BLOCK":
                frontier.append(
                    {
                        "actions": list(actions),
                        "total_cost": cost,
                        "flipped_to": res["verdict"],
                        "resulting_state": cur,
                        "resulting_score": res["score"],
                    }
                )
                continue

        # Generate legal single-step manipulations
        moves: list[tuple[str, dict[str, Any]]] = []
        if sim_c and "sim_off" not in actions:
            moves.append(("sim_off", {**cur, "sim_changed": False}))
        if dev_c and "new_device_off" not in actions:
            moves.append(("new_device_off", {**cur, "new_device": False}))
        if mem_c and "memory_off" not in actions:
            moves.append(("memory_off", {**cur, "memory_active": False}))
        if pat_c and "pattern_off" not in actions:
            moves.append(("pattern_off", {**cur, "patterns_on": False}))
        for drop in (1, 2, 3):
            act = f"vel_minus_{drop}"
            if vel_c >= drop and act not in actions:
                moves.append((act, {**cur, "vel_5m": vel_c - drop}))

        for act, nxt in moves:
            nc = cost + MANIPULATION_COSTS[act]
            nk = _key(nxt)
            if nk not in seen_cost or nc < seen_cost[nk]:
                seen_cost[nk] = nc
                heapq.heappush(pq, (nc, len(actions) + 1, (*actions, act), nk))

    frontier.sort(key=lambda x: (x["total_cost"], len(x["actions"])))
    return {
        "base_verdict": base_res["verdict"],
        "already_non_block": False,
        "evals": evals,
        "max_evals": max_evals,
        "cheapest_evasion": frontier[0] if frontier else None,
        "frontier": frontier,
        "costs": MANIPULATION_COSTS,
    }


def compute_verdict_stability(features: dict[str, Any]) -> dict[str, Any]:
    """Compute perturbation stability across vel+-1, amount+-25%, and memory on/off grid."""
    base = {
        "sim_changed": bool(features.get("sim_changed", True)),
        "new_device": bool(features.get("new_device", True)),
        "vel_5m": max(0, min(10, int(features.get("vel_5m", 3)))),
        "amount": float(features.get("amount", 2500.0)),
        "memory_active": bool(features.get("memory_active", True)),
        "patterns_on": bool(features.get("patterns_on", True)),
    }
    base_v = _eval_verdict(base)["verdict"]
    grid: list[tuple[str, dict[str, Any]]] = [
        ("vel-1", {**base, "vel_5m": max(0, base["vel_5m"] - 1)}),
        ("vel+1", {**base, "vel_5m": min(10, base["vel_5m"] + 1)}),
        ("vel-2", {**base, "vel_5m": max(0, base["vel_5m"] - 2)}),
        ("vel+2", {**base, "vel_5m": min(10, base["vel_5m"] + 2)}),
        ("amount-25%", {**base, "amount": round(base["amount"] * 0.75, 2)}),
        ("amount+25%", {**base, "amount": round(base["amount"] * 1.25, 2)}),
        ("amount-50%", {**base, "amount": round(base["amount"] * 0.50, 2)}),
        ("amount+50%", {**base, "amount": round(base["amount"] * 1.50, 2)}),
        ("memory_on", {**base, "memory_active": True}),
        ("memory_off", {**base, "memory_active": False}),
        ("pattern_off", {**base, "patterns_on": False}),
    ]
    rows: list[dict[str, Any]] = []
    agree = 0
    for name, st in grid:
        v = _eval_verdict(st)["verdict"]
        same = v == base_v
        if same:
            agree += 1
        rows.append({"perturbation": name, "verdict": v, "agrees": same})
    pct = round((agree / len(grid)) * 100)
    return {
        "base_verdict": base_v,
        "stability_pct": pct,
        "agree_count": agree,
        "total_count": len(grid),
        "label": f"Stability {pct}% ({agree}/{len(grid)} perturbations agree)",
        "perturbations": rows,
    }


__all__ = ["MANIPULATION_COSTS", "compute_verdict_stability", "find_evasion_frontier"]
