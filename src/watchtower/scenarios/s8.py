"""Scenario S8: Feedback correction of a bad pattern via refinement & supersession."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.bpv import BPVManager
from watchtower.config import load_settings
from watchtower.db import Database, parse_iso
from watchtower.feedback import FeedbackStore
from watchtower.generator.events import generate, load_jsonl
from watchtower.learning import LearningManager
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore


def run_s8(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    events = load_jsonl(meta.events_path)
    ben_evs = [e for e in events if e.get("benign_group") == "ben_legit_reset_04"]
    sample_evs = [e["event_id"] for e in ben_evs[:2]]

    sdir = work_dir / "scenarios" / "s8"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
    db.init_schema()
    db.insert_events(events)
    lineage = LineageWriter(db)
    tombstones = TombstoneStore(db, lineage=lineage)
    bpv = BPVManager(db=db, lineage=lineage, tombstones=tombstones)
    rev = RevocationManager(db=db, lineage=lineage, tombstones=tombstones)
    fb_store = FeedbackStore(db, lineage)
    lm = LearningManager(db=db, lineage=lineage, tombstones=tombstones, bpv=bpv, revocation=rev, feedback=fb_store)
    adapter = LocalMekoAdapter(sdir / "local")
    dp = adapter.datapack_create("patterns")

    t0 = parse_iso("2026-11-07T00:00:00Z")
    bad_pat = f"pat_{seed}_bad"
    bpv.promote(
        adapter,
        datapack_id=dp,
        pattern_id=bad_pat,
        body="broad password reset pattern causing false positives",
        evidence_event_ids=sample_evs,
        valid_from=(t0 + timedelta(hours=2)).isoformat(),
        trace_id="trc_s8_bad",
    )

    # Simulate 2 confirmed_benign feedback rows on the false positive pattern
    fb_ids: list[str] = []
    for i, ev in enumerate(ben_evs[:2], start=1):
        did = f"dec_C_s8_{i:02d}"
        lineage.log(trace_id=f"trc_s8_fp_{i}", decision_id=did, actor="lead_investigator", action="trace_emit")
        row = fb_store.ingest_one(
            {
                "decision_id": did,
                "event_id": ev["event_id"],
                "account_id": ev["account_id"],
                "outcome": "confirmed_benign",
                "strength": "strong",
                "ts": ev["ts"],
                "notes": f"false_positive pattern={bad_pat}",
            },
            seed=seed,
            session_k=2,
            source="ground_truth",
            actor="harness",
            trace_id=f"trc_s8_fb_{i}",
        )
        fb_ids.append(row.feedback_id)

    ev_tags = " ".join(f"[evt:{eid}]" for eid in sample_evs)
    cand = lm.propose(
        seed=seed,
        proposed_by="lead_investigator",
        kind="PATTERN_REFINEMENT",
        text=f"refined reset rule requiring second anomaly channel {ev_tags}",
        evidence_event_ids=sample_evs,
        feedback_ids=fb_ids,
        session_k=2,
        trace_id="trc_s8_propose",
    )
    new_pat = lm.approve(
        adapter,
        cand,
        datapack_id=dp,
        seed=seed,
        trace_id="trc_s8_approve",
        valid_from=(t0 + timedelta(hours=12)).isoformat(),
        supersede_pattern_id=bad_pat,
    )

    live_after = [p["pattern_id"] for p in bpv.live_patterns((t0 + timedelta(hours=14)).isoformat())]
    tmbs = [t for t in tombstones.list(open_only=False) if t["reason_code"] == "SUPERSEDED" and t["ref_id"] == bad_pat]
    adapter.close()
    db.close()

    assertions = {
        "two_benign_feedback_rows": len(fb_ids) == 2,
        "old_pattern_removed_from_q6": bad_pat not in live_after,
        "new_pattern_live_in_q6": new_pat in live_after,
        "superseded_tombstone_exists": len(tmbs) >= 1,
    }
    return {
        "id": "S8",
        "name": "Feedback correction (supersession)",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"old_pattern": bad_pat, "new_pattern": new_pat, "live_after": live_after},
        "events": [],
        "cards": [
            {
                "decision_id": f"dec_C_s8_{seed}_01",
                "trace_id": "trc_s8_approve",
                "artifact_id": f"card_s8_{new_pat}",
                "event_id": sample_evs[0],
                "seq": 1,
                "ts": (t0 + timedelta(hours=12)).isoformat(),
                "account_id": "system",
                "event_type": "pattern_refinement",
                "channel": "governance",
                "arm": "C",
                "action": "ALLOW",
                "primary_reason": f"2 confirmed_benign feedback rows refined and superseded {bad_pat} with {new_pat}",
                "summary": f"We SUPERSEDED {bad_pat} with {new_pat} after 2 confirmed_benign analyst feedbacks.",
                "claims": [f"Live Q6 now contains {live_after}.", f"Superseded tombstones: {len(tmbs)}."],
                "evidence_event_ids": sample_evs,
                "memory_ids": [],
                "sql_checks": [],
                "matched_pattern_ids": [new_pat],
            }
        ],
    }
