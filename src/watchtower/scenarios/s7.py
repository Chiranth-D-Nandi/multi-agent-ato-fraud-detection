"""Scenario S7: Cross-agent learning reuse (login_agent learns -> support/txn benefits)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.harness.sessions import run_seed_sessions


def run_s7(seed: int = 7, work_dir: Path = Path("data/sessions")) -> dict[str, Any]:
    rows, levents = run_seed_sessions(seed, "C", data_dir=work_dir)
    promoted = [e for e in levents if e["type"] == "candidate_approve"]
    s3_s4 = [r for r in rows if int(r["session_k"]) in (3, 4)]
    total_reuse = sum(int(r["reuse_citations"]) for r in rows)
    v2_intercepted = sum(int(r["intercepted_before_confirm"]) for r in s3_s4)

    assertions = {
        "pattern_promoted": len(promoted) >= 1,
        "cross_agent_reuse_citations": total_reuse >= 1,
        "v2_intercepted_before_confirm": v2_intercepted >= 1,
    }
    return {
        "id": "S7",
        "name": "Cross-agent learning reuse",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {
            "patterns_promoted": len(promoted),
            "reuse_citations": total_reuse,
            "v2_intercepted_before_confirm": v2_intercepted,
        },
        "events": [],
        "cards": [
            {
                "decision_id": f"dec_C_s7_{seed}_01",
                "trace_id": f"trc_s7_{seed}_reuse",
                "artifact_id": f"card_s7_{seed}",
                "event_id": "evt_s7_reuse",
                "seq": 1,
                "ts": "2026-11-08T12:00:00Z",
                "account_id": "system",
                "event_type": "pattern_reuse",
                "channel": "support",
                "arm": "C",
                "action": "BLOCK",
                "primary_reason": "Pattern promoted from V1 feedback intercepted later-session V2 attack across agents",
                "summary": f"We BLOCKED V2 attack using a pattern learned from earlier V1 feedback ({total_reuse} cross-agent reuse citations).",
                "claims": [f"Promoted patterns: {len(promoted)}.", f"V2 intercepted before confirm: {v2_intercepted}."],
                "evidence_event_ids": [],
                "memory_ids": [],
                "sql_checks": [],
                "matched_pattern_ids": [p["pattern_id"] for p in promoted[:2]],
            }
        ],
    }
