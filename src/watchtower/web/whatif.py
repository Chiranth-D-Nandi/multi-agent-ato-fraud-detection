"""What-If Counterfactual Lab & Flip-Point Sweep (Prompt 13 P3)."""

from __future__ import annotations

from typing import Any

from watchtower.core100x.domain_eval import detect_sim_swap_ato
from watchtower.web.frameworks import run_langgraph_adjudication
from watchtower.web.live import get_live_engine


def run_whatif(
    *,
    account: str = "acct_whatif",
    sim_changed: bool = True,
    new_device: bool = True,
    vel_5m: int = 3,
    amount: float = 2500.0,
    memory_active: bool = True,
    patterns_on: bool = True,
) -> dict[str, Any]:
    """Run real LangGraph adjudication with honest memory/pattern gating."""
    eff_vel = vel_5m if memory_active else min(vel_5m, 2)
    eff_sim = sim_changed
    eff_dev = new_device
    recall_ran = bool(memory_active and patterns_on)

    lg = run_langgraph_adjudication(
        account=account,
        sim_changed=eff_sim,
        vel_5m=eff_vel,
        new_device=eff_dev,
        sql_ctx=get_live_engine().sql,
        use_mcp_session=False,
    )
    verdict = str(lg["verdict"])
    score = float(lg["score"])
    responsible_node = "verdict"
    if not memory_active or not patterns_on:
        if verdict == "BLOCK":
            verdict = "STEP_UP"
        responsible_node = "pattern_recall"
    elif eff_vel >= 3 and eff_sim and eff_dev:
        responsible_node = "collect_signals"
    elif eff_vel >= 3:
        responsible_node = "sql_checks"

    caught_by: list[str] = []
    if eff_vel >= 1:
        caught_by.append("Login watcher")
    if eff_sim or eff_dev:
        caught_by.append("Device watcher")
    if amount >= 1000:
        caught_by.append("Transaction watcher")

    return {
        "account": account,
        "inputs": {
            "sim_changed": sim_changed,
            "new_device": new_device,
            "vel_5m": vel_5m,
            "amount": amount,
            "memory_active": memory_active,
            "patterns_on": patterns_on,
        },
        "verdict": verdict,
        "score": score,
        "responsible_node": responsible_node,
        "recall_executed": recall_ran,
        "caught_by": caught_by or ["Lead Investigator"],
        "nodes": lg.get("nodes", []),
    }


def run_whatif_sweep(
    *,
    sim_changed: bool = True,
    new_device: bool = True,
    vel_5m: int = 3,
    amount: float = 2500.0,
    memory_active: bool = True,
    patterns_on: bool = True,
) -> dict[str, Any]:
    """Compute exact decision flip-points by executing the detector over each axis."""
    base = run_whatif(
        sim_changed=sim_changed,
        new_device=new_device,
        vel_5m=vel_5m,
        amount=amount,
        memory_active=memory_active,
        patterns_on=patterns_on,
    )

    vel_sweep: list[dict[str, Any]] = []
    vel_flip_at: int | None = None
    prev_v: str | None = None
    for v in range(0, 11):
        det = detect_sim_swap_ato(sim_changed=sim_changed, vel_5m=v if memory_active else min(v, 2), new_device=new_device)
        verd = det["verdict"]
        if (not memory_active or not patterns_on) and verd == "BLOCK":
            verd = "STEP_UP"
        vel_sweep.append({"vel_5m": v, "verdict": verd, "score": det["score"]})
        if prev_v is not None and verd != prev_v and vel_flip_at is None:
            vel_flip_at = v
        prev_v = verd

    sim_flip = run_whatif(sim_changed=not sim_changed, new_device=new_device, vel_5m=vel_5m, amount=amount, memory_active=memory_active, patterns_on=patterns_on)["verdict"]
    dev_flip = run_whatif(sim_changed=sim_changed, new_device=not new_device, vel_5m=vel_5m, amount=amount, memory_active=memory_active, patterns_on=patterns_on)["verdict"]
    mem_flip = run_whatif(sim_changed=sim_changed, new_device=new_device, vel_5m=vel_5m, amount=amount, memory_active=not memory_active, patterns_on=patterns_on)["verdict"]

    return {
        "baseline": base,
        "velocity_sweep": vel_sweep,
        "tipping_points": {
            "vel_5m_flip_at": vel_flip_at,
            "sim_changed_toggle": {"from": base["verdict"], "to": sim_flip, "flips": sim_flip != base["verdict"]},
            "new_device_toggle": {"from": base["verdict"], "to": dev_flip, "flips": dev_flip != base["verdict"]},
            "memory_active_toggle": {"from": base["verdict"], "to": mem_flip, "flips": mem_flip != base["verdict"]},
        },
    }
