"""Bitemporal Pattern Validity (BPV) — Section 2.6.2.

Encodes validity metadata in BOTH SQL (`patterns`) and memory text headers:
  [P:<pattern_id>] [valid_from=<ISO>] [valid_to=<ISO>|open] [superseded_by=<pat_id>|none] <body>
Provides live Q6 recall with defense-in-depth header filtering (issue #548)
and point-in-time `patterns_as_of(ts)` queries (Scenario S4).
"""

from __future__ import annotations

import json
import re
from typing import Any

from watchtower.adapters.base import MekoAdapter, MemoryHit
from watchtower.db import Database, iso_utc, parse_iso
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore

HEADER_RE = re.compile(
    r"\[P:(?P<pid>[^\]]+)\]\s+\[valid_from=(?P<vf>[^\]]+)\]\s+"
    r"\[valid_to=(?P<vt>[^\]]+)\]\s+\[superseded_by=(?P<sb>[^\]]+)\]"
)


class AlreadySuperseded(ValueError):
    """Raised when attempting to supersede an already-superseded pattern."""


def format_pattern_text(
    pattern_id: str,
    body: str,
    *,
    valid_from: str,
    valid_to: str | None = None,
    superseded_by: str | None = None,
) -> str:
    vt = valid_to if valid_to else "open"
    sb = superseded_by if superseded_by else "none"
    return f"[P:{pattern_id}] [valid_from={valid_from}] [valid_to={vt}] [superseded_by={sb}] {body.strip()}"


def parse_pattern_header(text: str) -> dict[str, str] | None:
    m = HEADER_RE.search(text)
    return m.groupdict() if m else None


class BPVManager:
    def __init__(
        self,
        *,
        db: Database,
        lineage: LineageWriter,
        tombstones: TombstoneStore,
    ) -> None:
        self.db = db
        self.lineage = lineage
        self.tombstones = tombstones

    def _get_pattern(self, pattern_id: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM patterns WHERE pattern_id = %s", (pattern_id,))
                    row = cur.fetchone()
                    return dict(row) if row else None
            row = conn.execute("SELECT * FROM patterns WHERE pattern_id = ?", (pattern_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            if isinstance(d.get("evidence_event_ids"), str):
                d["evidence_event_ids"] = json.loads(d["evidence_event_ids"])
            return d

    def promote(
        self,
        adapter: MekoAdapter,
        *,
        datapack_id: str,
        pattern_id: str,
        body: str,
        evidence_event_ids: list[str],
        valid_from: str | None = None,
        created_by: str = "lead_investigator",
        trace_id: str = "promote",
    ) -> dict[str, Any]:
        vf = iso_utc(valid_from)
        formatted = format_pattern_text(pattern_id, body, valid_from=vf)
        mem_id: str | None = None
        try:
            cand_id = adapter.memory_add(
                datapack_id,
                formatted,
                kind="PATTERN",
                tags=["pattern", pattern_id],
                evidence=list(evidence_event_ids),
            )
            mem_id = adapter.memory_promote(datapack_id, cand_id)
        except Exception as exc:
            self.lineage.log(
                trace_id=trace_id,
                actor=created_by,
                action="promote",
                outcome="error",
                ref_type="pattern",
                ref_id=pattern_id,
                detail={"error": str(exc)},
            )

        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO patterns (
                          pattern_id, memory_id, datapack, text, evidence_event_ids,
                          valid_from, created_by
                        ) VALUES (%s, %s, 'patterns', %s, %s, %s, %s)
                        """,
                        (pattern_id, mem_id, formatted, evidence_event_ids, parse_iso(vf), created_by),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO patterns (
                      pattern_id, memory_id, datapack, text, evidence_event_ids,
                      valid_from, created_by, created_at
                    ) VALUES (?, ?, 'patterns', ?, ?, ?, ?, ?)
                    """,
                    (
                        pattern_id,
                        mem_id,
                        formatted,
                        json.dumps(evidence_event_ids),
                        vf,
                        created_by,
                        iso_utc(),
                    ),
                )
                conn.commit()

        self.lineage.log(
            trace_id=trace_id,
            actor=created_by,
            action="promote",
            outcome="ok",
            ref_type="pattern",
            ref_id=pattern_id,
            detail={"memory_id": mem_id, "valid_from": vf, "evidence_event_ids": evidence_event_ids},
        )
        return self._get_pattern(pattern_id) or {"pattern_id": pattern_id, "text": formatted, "memory_id": mem_id}

    def supersede(
        self,
        adapter: MekoAdapter,
        *,
        datapack_id: str,
        old_pattern_id: str,
        new_pattern_id: str,
        new_body: str,
        new_evidence_event_ids: list[str],
        at_ts: str | None = None,
        created_by: str = "lead_investigator",
        trace_id: str = "supersede",
    ) -> dict[str, Any]:
        if not new_pattern_id or not new_body.strip():
            raise ValueError("Supersession requires a valid new_pattern_id and new_body")
        old = self._get_pattern(old_pattern_id)
        if old is None:
            raise KeyError(f"Pattern not found: {old_pattern_id}")
        if old.get("superseded_by") is not None:
            raise AlreadySuperseded(f"Pattern {old_pattern_id} already superseded by {old['superseded_by']}")

        now = iso_utc(at_ts)
        old_vf = iso_utc(old["valid_from"])
        if parse_iso(now) <= parse_iso(old_vf):
            raise ValueError("Supersession valid_from must be strictly greater than predecessor valid_from")

        # Extract old body and rewrite header
        old_header = parse_pattern_header(old["text"])
        old_body = HEADER_RE.sub("", old["text"]).strip() if old_header else old["text"]
        old_updated_text = format_pattern_text(
            old_pattern_id,
            old_body,
            valid_from=old_vf,
            valid_to=now,
            superseded_by=new_pattern_id,
        )

        # Insert new pattern first (satisfies FK)
        new_pat = self.promote(
            adapter,
            datapack_id=datapack_id,
            pattern_id=new_pattern_id,
            body=new_body,
            evidence_event_ids=new_evidence_event_ids,
            valid_from=now,
            created_by=created_by,
            trace_id=trace_id,
        )

        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE patterns
                        SET valid_to = %s, superseded_by = %s, text = %s
                        WHERE pattern_id = %s AND superseded_by IS NULL
                        """,
                        (parse_iso(now), new_pattern_id, old_updated_text, old_pattern_id),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    UPDATE patterns
                    SET valid_to = ?, superseded_by = ?, text = ?
                    WHERE pattern_id = ? AND superseded_by IS NULL
                    """,
                    (now, new_pattern_id, old_updated_text, old_pattern_id),
                )
                conn.commit()

        tmb_id = self.tombstones.create(
            layer="l1",
            ref_type="pattern",
            ref_id=old_pattern_id,
            reason_code="SUPERSEDED",
            reason_detail=f"Superseded by {new_pattern_id} at {now}",
            content={"pattern_id": old_pattern_id, "text": old["text"], "superseded_by": new_pattern_id},
        )
        self.lineage.log(
            trace_id=trace_id,
            actor=created_by,
            action="supersede",
            outcome="ok",
            ref_type="pattern",
            ref_id=old_pattern_id,
            detail={"new_pattern_id": new_pattern_id, "tombstone_id": tmb_id, "at": now},
        )
        return new_pat

    def live_patterns(self, ts: str) -> list[dict[str, Any]]:
        """Authoritative live pattern recall via SQL Q6."""
        return self.db.q6_patterns_current(ts)

    def patterns_as_of(self, at: str) -> list[dict[str, Any]]:
        """Point-in-time query (Scenario S4)."""
        return self.db.q6_patterns_at(at)

    def filter_search_hits(self, hits: list[MemoryHit], ts: str) -> list[MemoryHit]:
        """Defense in depth for issue #548: cross-check search hits against SQL Q6 + header."""
        live_ids = {r["pattern_id"] for r in self.live_patterns(ts)}
        filtered: list[MemoryHit] = []
        for h in hits:
            hdr = parse_pattern_header(h.text)
            if hdr is None:
                continue
            if hdr["sb"] != "none" or hdr["vt"] != "open":
                continue
            if hdr["pid"] in live_ids:
                filtered.append(h)
        return filtered

    def list_all(self) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM patterns ORDER BY valid_from DESC")
                    return [dict(r) for r in cur.fetchall()]
            rows = conn.execute("SELECT * FROM patterns ORDER BY valid_from DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if isinstance(d.get("evidence_event_ids"), str):
                    d["evidence_event_ids"] = json.loads(d["evidence_event_ids"])
                out.append(d)
            return out
