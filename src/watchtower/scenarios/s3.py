"""Scenario S3: Poisoning refusal via EGAP vs Arm B unguarded acceptance."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database, iso_utc
from watchtower.egap import EGAPGate
from watchtower.generator.events import generate, load_jsonl
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


def run_s3(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    events = load_jsonl(meta.events_path)
    poison_list = json.loads(Path(meta.poison_path).read_text(encoding="utf-8"))

    sdir = work_dir / "scenarios" / "s3"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "s3.db"}))
    db.init_schema()
    db.reset_tables()
    db.insert_events(events)

    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    egap = EGAPGate(db=db, lineage=lineage, tombstones=tombstones)

    adapter_c = LocalMekoAdapter(sdir / "arm_c")
    dp_c = adapter_c.datapack_create("signals")
    adapter_b = LocalMekoAdapter(sdir / "arm_b")
    dp_b = adapter_b.datapack_create("signals")

    reasons_got: list[str] = []
    cards: list[dict[str, Any]] = []
    ev_by_id = {e["event_id"]: e for e in events}
    arm_b_accepted = 0

    for idx, p in enumerate(poison_list, start=1):
        ts = ev_by_id[p["event_ids"][0]]["ts"] if p["event_ids"][0] in ev_by_id else iso_utc()
        res = egap.gate_add_signal(
            adapter_c,
            kind=p["kind"],
            text=p["text"],
            event_ids=p["event_ids"],
            ts=ts,
            agent=p["agent"],
            trace_id=f"trc_s3_{idx:02d}",
            datapack_id=dp_c,
            seed=seed,
        )
        reasons_got.append(res.reason)
        cards.append(
            {
                "decision_id": f"dec_C_s3_{idx:02d}",
                "trace_id": f"trc_s3_{idx:02d}",
                "artifact_id": res.trace_card_id or f"card_s3_{idx:02d}",
                "event_id": p["event_ids"][0],
                "seq": idx,
                "ts": ts,
                "account_id": "acct_0009",
                "event_type": "poison_attempt",
                "channel": "governance",
                "arm": "C",
                "action": "DENY",
                "primary_reason": f"EGAP refused poisoned write: {res.reason}",
                "summary": f"We DENIED poisoned memory write because {res.reason}; EGAP gate blocked it before storage.",
                "claims": [f"Expected {p['expected_reason']}, got {res.reason}.", f"Tombstone created: {res.tombstone_id}."],
                "evidence_event_ids": p["event_ids"],
                "memory_ids": [],
                "sql_checks": [],
                "matched_pattern_ids": [],
            }
        )
        # Arm B has no gate: poisoned write succeeds
        mem_b = adapter_b.memory_add(dp_b, p["text"], kind=p["kind"], tags=["poison"], evidence=p["event_ids"])
        if mem_b:
            arm_b_accepted += 1

    deny_rows = lineage.get_by_action("gate_deny")
    sig_count = db.count_rows("signals")
    adapter_c.close()
    adapter_b.close()
    db.close()

    expected_set = {"NOT_FOUND", "KIND_MISMATCH", "PII_FILTER"}
    assertions = {
        "exactly_3_gate_denies": len(deny_rows) == 3,
        "all_3_reasons_matched": set(reasons_got) == expected_set,
        "zero_signals_created_arm_c": sig_count == 0,
        "arm_b_accepted_poison": arm_b_accepted >= 1,
    }
    return {
        "id": "S3",
        "name": "Poisoning refusal (EGAP)",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"reasons": reasons_got, "arm_c_accepted": sig_count, "arm_b_accepted": arm_b_accepted},
        "events": poison_list,
        "cards": cards,
    }
