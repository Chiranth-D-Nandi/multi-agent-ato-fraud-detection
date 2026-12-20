"""Two-layer memory discard audit: tombstone create/list/restore (Section 2.6.3)."""

from __future__ import annotations

import json
from typing import Any

from watchtower.db import Database, iso_utc
from watchtower.ids import tombstone_id
from watchtower.lineage import LineageWriter

VALID_REASONS = frozenset(
    {"DUPLICATE", "LOW_RELEVANCE", "SUPERSEDED", "PRIVACY_FILTER", "GATE_DENY", "EXPIRED"}
)


class TombstoneStore:
    def __init__(self, db: Database, lineage: LineageWriter | None = None) -> None:
        self.db = db
        self.lineage = lineage
        self._counter = 0

    def _next_id(self) -> str:
        n = self.db.count_rows("tombstones") + 1
        while True:
            self._counter = max(self._counter + 1, n)
            tid = tombstone_id(self._counter)
            if self.get(tid) is None:
                return tid

    def create(
        self,
        *,
        layer: str,
        ref_type: str,
        ref_id: str,
        reason_code: str,
        reason_detail: str = "",
        content: dict[str, Any],
    ) -> str:
        if reason_code not in VALID_REASONS:
            raise ValueError(f"Invalid tombstone reason_code: {reason_code!r}")
        tid = self._next_id()
        now = iso_utc()
        payload = json.dumps(content, default=str)
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO tombstones (
                          tombstone_id, layer, ref_type, ref_id, reason_code, reason_detail, content
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                        """,
                        (tid, layer, ref_type, ref_id, reason_code, reason_detail, payload),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO tombstones (
                      tombstone_id, layer, ref_type, ref_id, reason_code, reason_detail, content, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (tid, layer, ref_type, ref_id, reason_code, reason_detail, payload, now),
                )
                conn.commit()
        return tid

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        d = dict(row)
        if isinstance(d.get("content"), str):
            d["content"] = json.loads(d["content"])
        return d

    def get(self, tid: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM tombstones WHERE tombstone_id = %s", (tid,))
                    row = cur.fetchone()
                    return self._row_to_dict(row) if row else None
            row = conn.execute("SELECT * FROM tombstones WHERE tombstone_id = ?", (tid,)).fetchone()
            return self._row_to_dict(row) if row else None

    def list(self, *, open_only: bool = True, limit: int = 200) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    if open_only:
                        cur.execute(
                            "SELECT * FROM tombstones WHERE restored_at IS NULL ORDER BY created_at DESC LIMIT %s",
                            (limit,),
                        )
                    else:
                        cur.execute("SELECT * FROM tombstones ORDER BY created_at DESC LIMIT %s", (limit,))
                    return [self._row_to_dict(r) for r in cur.fetchall()]
            if open_only:
                rows = conn.execute(
                    "SELECT * FROM tombstones WHERE restored_at IS NULL ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tombstones ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def mark_restored(self, tid: str, restored_ref_id: str, trace_id: str = "restore") -> None:
        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE tombstones SET restored_at = %s, restored_ref_id = %s WHERE tombstone_id = %s",
                        (now, restored_ref_id, tid),
                    )
                conn.commit()
            else:
                conn.execute(
                    "UPDATE tombstones SET restored_at = ?, restored_ref_id = ? WHERE tombstone_id = ?",
                    (now, restored_ref_id, tid),
                )
                conn.commit()
        if self.lineage is not None:
            self.lineage.log(
                trace_id=trace_id,
                actor="ui",
                action="restore",
                outcome="ok",
                ref_type="tombstone",
                ref_id=tid,
                detail={"restored_ref_id": restored_ref_id},
            )
