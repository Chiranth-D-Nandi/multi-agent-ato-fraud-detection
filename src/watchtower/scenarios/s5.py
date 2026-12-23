"""Scenario S5: Datapack-per-role access denial for billing_agent."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.access import enforce_access
from watchtower.adapters.base import AccessDenied
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database, iso_utc
from watchtower.lineage import LineageWriter


def run_s5(seed: int = 7, work_dir: Path = Path("data")) -> dict[str, Any]:
    sdir = work_dir / "scenarios" / "s5"
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "s5.db"}))
    db.init_schema()
    db.reset_tables()
    lineage = LineageWriter(db)
    adapter = LocalMekoAdapter(sdir / "local")
    dp_sig = adapter.datapack_create("signals")
    dp_pat = adapter.datapack_create("patterns")
    adapter.artifact_put(dp_pat, "card_dec_secret", b'{"pattern":"device_farm"}')

    denied_msgs: list[str] = []
    for op in ("artifact_get", "memory_search"):
        try:
            enforce_access(
                adapter=adapter,
                lineage=lineage,
                datapack_id=dp_pat,
                datapack_name="patterns",
                principal="billing_agent",
                op=op,
                trace_id=f"trc_s5_{op}",
                ref_id="card_dec_secret",
            )
        except AccessDenied as exc:
            denied_msgs.append(str(exc))

    # Channel agent still succeeds on signals datapack
    channel_ok = True
    try:
        enforce_access(
            adapter=adapter,
            lineage=lineage,
            datapack_id=dp_sig,
            datapack_name="signals",
            principal="login_agent",
            op="memory_search",
            trace_id="trc_s5_login_ok",
        )
    except AccessDenied:
        channel_ok = False

    deny_rows = lineage.get_by_action("access_deny")
    adapter.close()
    db.close()

    assertions = {
        "two_access_deny_rows": len(deny_rows) == 2,
        "plain_language_reason": all("datapack-scoped" in m for m in denied_msgs),
        "channel_agent_still_succeeds": channel_ok,
    }
    cards = [
        {
            "decision_id": "dec_C_s5_01",
            "trace_id": "trc_s5_artifact_get",
            "artifact_id": "card_s5_deny",
            "event_id": "evt_access_01",
            "seq": 1,
            "ts": iso_utc("2026-11-08T16:00:00Z"),
            "account_id": "billing_agent",
            "event_type": "access_request",
            "channel": "governance",
            "arm": "C",
            "action": "DENY",
            "primary_reason": denied_msgs[0] if denied_msgs else "access denied",
            "summary": "We DENIED billing_agent access to patterns datapack; access is datapack-scoped by role.",
            "claims": list(dict.fromkeys(denied_msgs)),
            "evidence_event_ids": [],
            "memory_ids": [],
            "sql_checks": [],
            "matched_pattern_ids": [],
        }
    ]
    return {
        "id": "S5",
        "name": "Datapack access denial",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"access_deny_rows": len(deny_rows), "channel_agent_ok": channel_ok},
        "events": [],
        "cards": cards,
    }
