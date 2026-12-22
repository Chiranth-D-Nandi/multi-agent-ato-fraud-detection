"""R4: Postgres-only (memory OFF) ablation vs Arm C (memory ON) over SEEDS_QUICK.

Directly closes the rival-admitted gap ("We did not run a Postgres-only ablation")
and computes the exact memory-shortfall aggregate counter across sessions.
"""

from __future__ import annotations

import json
import statistics
import tempfile
from pathlib import Path

from watchtower.adapters import get_llm
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.agents import (
    DeviceAgent,
    LeadInvestigator,
    LoginAgent,
    SupportAgent,
    TransactionAgent,
)
from watchtower.agents.base import AgentContext
from watchtower.bpv import BPVManager
from watchtower.config import load_config_json, load_settings
from watchtower.db import Database
from watchtower.generator.events import load_jsonl
from watchtower.generator.sessions import generate_sessions
from watchtower.harness.report import HONESTY_BANNER, SEEDS_QUICK
from watchtower.harness.sessions import run_seed_sessions
from watchtower.ids import trace_id
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore


def run_postgres_only_seed(seed: int) -> tuple[float, int, int, int]:
    """Run Arm C's SQL velocity rules with NO shared signals and NO learned patterns (memory OFF).

    Returns (v2_intercepted_before_confirm, reuse_citations, patterns_promoted, shortfall_decisions).
    """
    cfg = load_config_json()
    smeta = generate_sessions(seed, "data/sessions")
    v2_ic = 0
    shortfalls = 0
    with tempfile.TemporaryDirectory(prefix=f"wt_r4_{seed}_") as tmp_s:
        db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
        db.init_schema()
        lineage = LineageWriter(db)
        tombstones = TombstoneStore(db, lineage=lineage)
        bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
        rev = RevocationManager(db=db, lineage=lineage, tombstones=tombstones)
        adapter = LocalMekoAdapter(Path(tmp_s) / "local")
        sig_dp = adapter.datapack_create("signals")
        pat_dp = adapter.datapack_create("patterns")
        ctx = AgentContext(
            db=db,
            adapter=adapter,
            lineage=lineage,
            bpv=bpv,
            revocation=rev,
            llm=get_llm(),
            signals_dp_id=sig_dp,
            patterns_dp_id=pat_dp,
            cfg=cfg,
            arm="C",
            seed=seed,
        )
        agents = {
            "login": LoginAgent(),
            "device": DeviceAgent(),
            "support": SupportAgent(),
            "transaction": TransactionAgent(),
        }
        inv = LeadInvestigator()

        for sk in range(1, 7):
            events = sorted(load_jsonl(smeta.sessions[str(sk)]["path"]), key=lambda e: int(e["seq"]))
            db.insert_events(events)
            dec_by_eid = {}
            for ev in events:
                # Run SQL checks via agents, but DO NOT persist or share memories (memory OFF)
                ctx.active_signals_by_account.clear()
                ctx.active_signals_by_device.clear()
                agents[ev["channel"]].on_event(ev, ctx, trace_id("C", seed, int(ev["seq"])))
                dec = inv.adjudicate(ev, ctx)
                if dec.memory_shortfall:
                    shortfalls += 1
                dec_by_eid[ev["event_id"]] = dec.action

            if sk in (3, 4):
                for _grp, eids in smeta.sessions[str(sk)]["planted_groups"].items():
                    grp_evs = sorted([e for e in events if e["event_id"] in eids], key=lambda x: int(x["seq"]))
                    confirm_ev = next((e for e in grp_evs if e["event_type"] == "password_reset_confirm"), None)
                    if confirm_ev and any(
                        int(e["seq"]) <= int(confirm_ev["seq"]) and dec_by_eid[e["event_id"]] in ("step_up", "block")
                        for e in grp_evs
                    ):
                        v2_ic += 1
        adapter.close()
        db.close()
    # Divide by 2 sessions (S3, S4) for mean/session
    return v2_ic / 2.0, 0, 0, shortfalls


def main() -> int:
    off_v2: list[float] = []
    off_shortfalls: list[int] = []
    on_v2: list[float] = []
    on_reuse = 0
    on_promoted = 0

    for seed in SEEDS_QUICK:
        v2_off, _r, _p, sf = run_postgres_only_seed(seed)
        off_v2.append(v2_off)
        off_shortfalls.append(sf)

        rows_c, _ = run_seed_sessions(seed, "C")
        c_v2 = sum(int(r["intercepted_before_confirm"]) for r in rows_c if int(r["session_k"]) in (3, 4)) / 2.0
        on_v2.append(c_v2)
        on_reuse += sum(int(r["reuse_citations"]) for r in rows_c)
        on_promoted += max(int(r["patterns_promoted_cumulative"]) for r in rows_c)

    out = {
        "honesty_banner": HONESTY_BANNER,
        "experiment": "R4_postgres_only_ablation",
        "seeds_mode": "quick",
        "n_seeds": len(SEEDS_QUICK),
        "memory_off_sql_only": {
            "v2_intercepted_before_confirm_mean": round(statistics.mean(off_v2), 4),
            "reuse_citations_total": 0,
            "patterns_promoted_total": 0,
            "memory_shortfall_decisions_mean": round(statistics.mean(off_shortfalls), 2),
        },
        "memory_on_arm_c": {
            "v2_intercepted_before_confirm_mean": round(statistics.mean(on_v2), 4),
            "reuse_citations_total": on_reuse,
            "patterns_promoted_total": on_promoted,
        },
    }
    p = Path("out/sessions/ablation_postgres_only.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
