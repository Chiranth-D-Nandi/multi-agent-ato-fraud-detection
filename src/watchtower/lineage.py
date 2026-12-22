"""Canonical SQL lineage audit writer (one row per action)."""

from __future__ import annotations

import json
from typing import Any

from watchtower.db import Database, iso_utc

VALID_ACTIONS = frozenset(
    {
        "memory_add",
        "memory_search",
        "kb_search",
        "sql_query",
        "gate_allow",
        "gate_deny",
        "promote",
        "supersede",
        "revoke",
        "restore",
        "access_deny",
        "approve",
        "approve_deny",
        "checkpoint",
        "resume",
        "trace_emit",
        "artifact_put",
        "feedback_ingest",
        "candidate_propose",
        "candidate_approve",
        "candidate_reject",
        "drift_alert",
    }
)


class LineageWriter:
    def __init__(self, db: Database) -> None:
        self.db = db

    def log(
        self,
        *,
        trace_id: str,
        actor: str,
        action: str,
        outcome: str = "ok",
        decision_id: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> int:
        if action not in VALID_ACTIONS:
            raise ValueError(f"Invalid lineage action: {action!r}")
        if outcome not in ("ok", "deny", "error"):
            raise ValueError(f"Invalid lineage outcome: {outcome!r}")
        payload = detail or {}
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO lineage (
                          trace_id, decision_id, actor, action, ref_type, ref_id, detail, outcome
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                        RETURNING lineage_id
                        """,
                        (
                            trace_id,
                            decision_id,
                            actor,
                            action,
                            ref_type,
                            ref_id,
                            json.dumps(payload, default=str),
                            outcome,
                        ),
                    )
                    lid = int(cur.fetchone()["lineage_id"])
                conn.commit()
                return lid
            cur = conn.execute(
                """
                INSERT INTO lineage (
                  ts, trace_id, decision_id, actor, action, ref_type, ref_id, detail, outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    iso_utc(),
                    trace_id,
                    decision_id,
                    actor,
                    action,
                    ref_type,
                    ref_id,
                    json.dumps(payload, default=str),
                    outcome,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_by_trace(self, trace_id: str) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM lineage WHERE trace_id = %s ORDER BY lineage_id ASC",
                        (trace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]
            rows = conn.execute(
                "SELECT * FROM lineage WHERE trace_id = ? ORDER BY lineage_id ASC", (trace_id,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if "detail" in d and isinstance(d["detail"], str):
                    d["detail"] = json.loads(d["detail"])
                out.append(d)
            return out

    def list_all(self, limit: int = 1000) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM lineage ORDER BY lineage_id DESC LIMIT %s", (limit,)
                    )
                    return [dict(r) for r in cur.fetchall()]
            rows = conn.execute(
                "SELECT * FROM lineage ORDER BY lineage_id DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if "detail" in d and isinstance(d["detail"], str):
                    d["detail"] = json.loads(d["detail"])
                out.append(d)
            return out

    def _query(self, sql_pg: str, sql_sq: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(sql_pg, params)
                    return [dict(r) for r in cur.fetchall()]
            rows = conn.execute(sql_sq, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if "detail" in d and isinstance(d["detail"], str):
                    d["detail"] = json.loads(d["detail"])
                out.append(d)
            return out

    def count_action(self, action: str, outcome: str | None = None) -> int:
        if outcome:
            rows = self._query(
                "SELECT count(*) AS c FROM lineage WHERE action = %s AND outcome = %s",
                "SELECT count(*) AS c FROM lineage WHERE action = ? AND outcome = ?",
                (action, outcome),
            )
        else:
            rows = self._query(
                "SELECT count(*) AS c FROM lineage WHERE action = %s",
                "SELECT count(*) AS c FROM lineage WHERE action = ?",
                (action,),
            )
        return int(rows[0]["c"]) if rows else 0

    def get_by_action(self, action: str) -> list[dict[str, Any]]:
        return self._query(
            "SELECT * FROM lineage WHERE action = %s ORDER BY lineage_id ASC",
            "SELECT * FROM lineage WHERE action = ? ORDER BY lineage_id ASC",
            (action,),
        )
