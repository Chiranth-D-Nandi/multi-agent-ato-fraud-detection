"""Precompute static GitHub Pages replay bundle into dist/ (Section 5.4)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT, load_settings
from watchtower.db import Database
from watchtower.generator.events import generate
from watchtower.lineage import LineageWriter
from watchtower.scenarios import run_all_scenarios
from watchtower.tombstones import TombstoneStore


def _git_sha() -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() or "uncommitted"
    except Exception:
        return "uncommitted"


def build_replay(
    *,
    seed: int = 7,
    dist_dir: Path | str = "dist",
    out_dir: Path | str = "out",
    data_dir: Path | str = "data",
) -> dict[str, Any]:
    dist = Path(dist_dir)
    out = Path(out_dir)
    data = Path(data_dir)
    if dist.exists():
        shutil.rmtree(dist)
    (dist / "data" / "benchmark").mkdir(parents=True, exist_ok=True)

    # Copy static frontend (no build step)
    static_dir = REPO_ROOT / "static"
    for fname in ("index.html", "app.js", "p14.js", "p15.js", "overdrive.js", "styles.css"):
        src = static_dir / fname
        if src.exists():
            shutil.copyfile(src, dist / fname)

    # Generate seed events + run all 6 scenarios
    meta = generate(seed, data)
    scenarios = run_all_scenarios(seed=seed, work_dir=data, out_path=out / "scenarios.json")

    # Collect sample tombstones from S3 & S4 for the Replay UI
    tombstones_out: list[dict[str, Any]] = []
    for sub in ("s3/s3.db", "s4/s4.db"):
        p = data / "scenarios" / sub
        if p.exists():
            db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": p}))
            ts = TombstoneStore(db, lineage=LineageWriter(db))
            tombstones_out.extend(ts.list(open_only=False, limit=20))
            db.close()

    # Collect sample signals from S1 for Memory tab
    signals_out: list[dict[str, Any]] = []
    s1_db = data / "scenarios" / "s1" / "s1.db"
    if s1_db.exists():
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": s1_db}))
        signals_out = db.list_signals(limit=50)
        db.close()

    # Collect patterns from S4
    patterns_out: list[dict[str, Any]] = []
    s4_db = data / "scenarios" / "s4" / "s4.db"
    if s4_db.exists():
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": s4_db}))
        from watchtower.bpv import BPVManager

        bpv = BPVManager(db=db, lineage=LineageWriter(db), tombstones=TombstoneStore(db))
        patterns_out = bpv.list_all()
        db.close()

    replay_payload = {
        "seed": seed,
        "events_sha256": meta.sha256,
        "n_events": meta.n_events,
        "scenarios": scenarios,
        "signals": signals_out,
        "patterns": patterns_out,
        "tombstones": tombstones_out,
    }
    (dist / "data" / "replay.json").write_text(json.dumps(replay_payload, default=str), encoding="utf-8")

    # Copy benchmark summary + raw results.csv if present
    summary_src = out / "summary.json"
    if summary_src.exists():
        shutil.copyfile(summary_src, dist / "data" / "benchmark" / "summary.json")
    csv_src = out / "raw" / "results.csv"
    if csv_src.exists():
        shutil.copyfile(csv_src, dist / "data" / "benchmark" / "results.csv")
    three_way_src = out / "benchmark_100x" / "three_way.json"
    if three_way_src.exists():
        shutil.copyfile(three_way_src, dist / "data" / "benchmark" / "three_way_100x.json")

    # Emit serialized multi-client federation state for offline/static replay
    from watchtower.core100x.contracts import ContextItem, ContextPack
    from watchtower.core100x.federation import FederatedClient, MultiClientFederation

    fed = MultiClientFederation()
    fed.register(FederatedClient("claude_code", "langgraph", "login_agent", {"sql", "memory"}))
    fed.register(FederatedClient("cursor", "autogen", "device_agent", {"memory", "trace"}))
    fed.register(
        FederatedClient(
            "watchtower_custom",
            "crewai",
            "lead_investigator",
            {"sql", "memory", "trace"},
        )
    )
    fed_pack = ContextPack(
        caseId="fed_case_001",
        role="login_agent",
        items=[
            ContextItem("sql", "velocity_5m:acct_0001", 1.0, "postgres"),
            ContextItem("memory", "pat_7_smoke", 0.91, "meko"),
            ContextItem("trace", "dec_C_7_00220", 0.88, "dag"),
        ],
        rotScore=0.08,
    )
    fed.a2a_handshake("claude_code", "cursor", fed_pack)
    fed.a2a_handshake("cursor", "watchtower_custom", fed_pack)
    fed.write_shared_fact("claude_code", "acct_0001", "high_risk_sim_swap")
    (dist / "data" / "federation.json").write_text(
        json.dumps(
            {
                "clients": [
                    {
                        "client_id": c.client_id,
                        "framework": c.framework,
                        "role": c.role,
                        "capabilities": sorted(c.capabilities),
                        "latency_ms": c.latency_ms,
                        "error_rate": c.error_rate,
                        "active": c.active,
                    }
                    for c in fed.clients.values()
                ],
                "frameworks": sorted({c.framework for c in fed.clients.values()}),
                "handshakes": list(fed.handshakes),
                "conflicts": list(fed.conflict_queue),
                "shared_facts": dict(fed.shared_facts),
                "session_log": list(fed.session_log),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Copy sessionized adaptive benchmark outputs if present (Phase 2)
    sess_sum_src = out / "sessions" / "summary_sessions.json"
    if sess_sum_src.exists():
        shutil.copyfile(sess_sum_src, dist / "data" / "benchmark" / "sessions_summary.json")
    le_src = out / "sessions" / "learning_events.jsonl"
    if le_src.exists():
        learning_rows = [
            json.loads(line)
            for line in le_src.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        (dist / "data" / "learning.json").write_text(
            json.dumps(learning_rows[:250], default=str), encoding="utf-8"
        )

    # Copy Meko self-learning cloud smoke output if present (Feature A);
    # otherwise emit an honest local-unavailable JSON so the UI never 404s.
    sl_src = out / "selflearning" / "smoke.json"
    if sl_src.exists():
        shutil.copyfile(sl_src, dist / "data" / "selflearning.json")
    else:
        (dist / "data" / "selflearning.json").write_text(
            json.dumps(
                {
                    "status": "unavailable",
                    "reason": "self-learning is a Meko Cloud feature; run scripts/selflearning_smoke.py with MEKO_MODE=cloud",
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    build_meta = {
        "seed": seed,
        "events_sha256": meta.sha256,
        "built_at_utc": datetime.now(UTC).isoformat(),
        "git_sha": _git_sha(),
        "scenario_count": len(scenarios),
        "all_scenarios_passed": all(s["passed"] for s in scenarios),
    }
    (dist / "data" / "meta.json").write_text(json.dumps(build_meta, indent=2), encoding="utf-8")
    return build_meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build static GitHub Pages replay bundle into dist/")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--dist", type=str, default="dist")
    parser.add_argument("--out", type=str, default="out")
    parser.add_argument("--data", type=str, default="data")
    args = parser.parse_args(argv)
    meta = build_replay(seed=args.seed, dist_dir=args.dist, out_dir=args.out, data_dir=args.data)
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
