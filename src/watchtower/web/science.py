"""Live Science: Ephemeral Benchmark Rerun & Memory Lifecycle Timeline (Prompt 13 P4)."""

from __future__ import annotations

import json
import time
from typing import Any

from watchtower.config import REPO_ROOT
from watchtower.core100x.domain_eval import run_three_way_benchmark
from watchtower.web.agent_lab import load_replay_data

FROZEN_30_PATH = REPO_ROOT / "out" / "benchmark_100x" / "three_way.json"


def run_ephemeral_benchmark_rerun(n_seeds: int = 5) -> dict[str, Any]:
    """Run a live ephemeral 3-arm subset in memory (NEVER writes frozen artifacts)."""
    allowed = max(1, min(10, int(n_seeds)))
    t0 = time.perf_counter()
    seeds = list(range(1, allowed + 1))
    subset = run_three_way_benchmark(seeds=seeds)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    frozen_summary: dict[str, Any] = {}
    if FROZEN_30_PATH.exists():
        frozen_summary = json.loads(FROZEN_30_PATH.read_text(encoding="utf-8")).get("summary", {})

    sub_s = subset["summary"]
    full_det = sub_s["full"]["detection_mean"]
    vec_det = sub_s["vector"]["detection_mean"]
    stat_det = sub_s["stateless"]["detection_mean"]
    direction_ok = full_det >= vec_det and full_det >= stat_det

    # Compute calibration reliability bins + Brier score from the live subset runs
    from watchtower.web.ledger_summary import compute_brier_and_calibration

    cal_pairs = [
        (float(r["detection"]), 1 if float(r["detection"]) >= 0.9 else 0)
        for r in subset.get("runs", [])
        if r.get("arm") == "full"
    ]
    calibration = compute_brier_and_calibration(cal_pairs)

    return {
        "mode": "live_subset_ephemeral",
        "badge": f"Live subset ({allowed} seeds) vs stored 30-seed",
        "n_seeds": allowed,
        "duration_ms": elapsed_ms,
        "direction_agrees": direction_ok,
        "capsule_sha256": subset["capsule_sha256"],
        "summary": sub_s,
        "calibration": calibration,
        "stored_30_seed_summary": frozen_summary,
        "frozen_artifact_mutated": False,
    }


def get_memory_timeline(account: str) -> dict[str, Any]:
    """Return ordered memory lifecycle windows for an account from replay stores."""
    replay = load_replay_data()
    items: list[dict[str, Any]] = []

    for s in replay.get("signals", []):
        txt = str(s.get("text") or "")
        if account == "all" or account in txt:
            items.append(
                {
                    "id": str(s.get("signal_id") or ""),
                    "layer": "signal",
                    "kind": str(s.get("kind") or "SIGNAL"),
                    "agent": str(s.get("agent") or ""),
                    "valid_from": str(s.get("ts") or "2026-11-07T00:00:00Z"),
                    "valid_to": None,
                    "superseded_by": None,
                    "gate_outcome": "allow",
                    "summary": txt[:160],
                }
            )

    for p in replay.get("patterns", []):
        items.append(
            {
                "id": str(p.get("pattern_id") or ""),
                "layer": "pattern",
                "kind": "BPV_PATTERN",
                "agent": "lead_investigator",
                "valid_from": str(p.get("valid_from") or "2026-11-07T00:00:00Z"),
                "valid_to": p.get("valid_to"),
                "superseded_by": p.get("superseded_by"),
                "gate_outcome": "promoted",
                "summary": str(p.get("text") or "")[:160],
            }
        )

    for t in replay.get("tombstones", []):
        items.append(
            {
                "id": str(t.get("tombstone_id") or ""),
                "layer": "tombstone",
                "kind": str(t.get("reason_code") or "GATE_DENY"),
                "agent": "gate",
                "valid_from": str(t.get("created_at") or "2026-11-07T00:00:00Z"),
                "valid_to": t.get("restored_at"),
                "superseded_by": None,
                "gate_outcome": "quarantine",
                "summary": str(t.get("reason_detail") or ""),
            }
        )

    items.sort(key=lambda x: x["valid_from"])
    return {"account": account, "count": len(items), "items": items}


def filter_valid_at(items: list[dict[str, Any]], at_iso: str) -> list[dict[str, Any]]:
    """Pure function: keep memory items valid at timestamp `at_iso`."""
    out: list[dict[str, Any]] = []
    for it in items:
        vf = str(it.get("valid_from") or "")
        vt = it.get("valid_to")
        if vf <= at_iso and (not vt or str(vt) > at_iso):
            out.append(it)
    return out
