"""Revocation list and loopjacking-proof approval binding (Section 2.6.4)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from watchtower.db import Database, iso_utc, parse_iso
from watchtower.ids import approval_id, canonical_json, revocation_id, sha256_text
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore


class ApprovalBindingError(PermissionError):
    """Raised when HITL approval binding verification fails."""


class RevocationManager:
    def __init__(
        self,
        *,
        db: Database,
        lineage: LineageWriter,
        tombstones: TombstoneStore | None = None,
        approval_ttl_min: int = 15,
    ) -> None:
        self.db = db
        self.lineage = lineage
        self.tombstones = tombstones
        self.approval_ttl_min = approval_ttl_min
        self._rev_seq = 0
        self._apr_seq = 0

    def revoke(
        self,
        pattern_id: str,
        *,
        reason: str,
        actor: str = "lead_investigator",
        trace_id: str = "revoke",
        at_ts: str | None = None,
    ) -> str:
        self._rev_seq += 1
        rid = revocation_id(self.db.count_rows("revocations") + self._rev_seq)
        now = iso_utc(at_ts)
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE patterns SET revoked_at = %s WHERE pattern_id = %s",
                        (parse_iso(now), pattern_id),
                    )
                    cur.execute(
                        """
                        INSERT INTO revocations (revocation_id, pattern_id, revoked_at, reason, actor)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (rid, pattern_id, parse_iso(now), reason, actor),
                    )
                conn.commit()
            else:
                conn.execute(
                    "UPDATE patterns SET revoked_at = ? WHERE pattern_id = ?",
                    (now, pattern_id),
                )
                conn.execute(
                    """
                    INSERT INTO revocations (revocation_id, pattern_id, revoked_at, reason, actor)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (rid, pattern_id, now, reason, actor),
                )
                conn.commit()

        if self.tombstones is not None:
            self.tombstones.create(
                layer="l1",
                ref_type="pattern",
                ref_id=pattern_id,
                reason_code="SUPERSEDED",
                reason_detail=f"Revoked ({rid}): {reason}",
                content={"pattern_id": pattern_id, "revocation_id": rid, "reason": reason},
            )
        self.lineage.log(
            trace_id=trace_id,
            actor=actor,
            action="revoke",
            outcome="ok",
            ref_type="pattern",
            ref_id=pattern_id,
            detail={"revocation_id": rid, "reason": reason},
        )
        return rid

    def revoked_pattern_ids(self) -> set[str]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT pattern_id FROM revocations")
                    return {r["pattern_id"] for r in cur.fetchall()}
            rows = conn.execute("SELECT pattern_id FROM revocations").fetchall()
            return {r["pattern_id"] for r in rows}

    def create_approval(self, trace_id: str, request: dict[str, Any]) -> tuple[str, str]:
        self._apr_seq += 1
        aid = approval_id(self.db.count_rows("approvals") + self._apr_seq)
        req_hash = sha256_text(canonical_json(request))
        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO approvals (approval_id, trace_id, request_hash, status)
                        VALUES (%s, %s, %s, 'pending')
                        """,
                        (aid, trace_id, req_hash),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO approvals (approval_id, trace_id, request_hash, status, created_at)
                    VALUES (?, ?, ?, 'pending', ?)
                    """,
                    (aid, trace_id, req_hash, now),
                )
                conn.commit()
        return aid, req_hash

    def verify_and_consume_approval(
        self,
        *,
        approval_id_val: str,
        trace_id: str,
        request: dict[str, Any],
        decider: str = "reviewer",
    ) -> bool:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM approvals WHERE approval_id = %s", (approval_id_val,))
                    row = cur.fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id_val,)
                ).fetchone()

        if row is None:
            self.lineage.log(
                trace_id=trace_id,
                actor=decider,
                action="approve_deny",
                outcome="deny",
                ref_type="approval",
                ref_id=approval_id_val,
                detail={"reason": "APPROVAL_NOT_FOUND"},
            )
            raise ApprovalBindingError("APPROVAL_NOT_FOUND")

        rec = dict(row)
        created = parse_iso(rec["created_at"])
        if rec["status"] != "pending" or datetime.now(UTC) > created + timedelta(minutes=self.approval_ttl_min):
            self.lineage.log(
                trace_id=trace_id,
                actor=decider,
                action="approve_deny",
                outcome="deny",
                ref_type="approval",
                ref_id=approval_id_val,
                detail={"reason": "STALE_APPROVAL", "status": rec["status"]},
            )
            raise ApprovalBindingError("STALE_APPROVAL")

        expected_hash = sha256_text(canonical_json(request))
        if rec["trace_id"] != trace_id or rec["request_hash"] != expected_hash:
            self.lineage.log(
                trace_id=trace_id,
                actor=decider,
                action="approve_deny",
                outcome="deny",
                ref_type="approval",
                ref_id=approval_id_val,
                detail={
                    "reason": "APPROVAL_BINDING_MISMATCH",
                    "trace_match": rec["trace_id"] == trace_id,
                    "hash_match": rec["request_hash"] == expected_hash,
                },
            )
            raise ApprovalBindingError("APPROVAL_BINDING_MISMATCH")

        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE approvals SET status='approved', decided_at=%s, decider=%s WHERE approval_id=%s",
                        (parse_iso(now), decider, approval_id_val),
                    )
                conn.commit()
            else:
                conn.execute(
                    "UPDATE approvals SET status='approved', decided_at=?, decider=? WHERE approval_id=?",
                    (now, decider, approval_id_val),
                )
                conn.commit()

        self.lineage.log(
            trace_id=trace_id,
            actor=decider,
            action="approve",
            outcome="ok",
            ref_type="approval",
            ref_id=approval_id_val,
            detail={"request_hash": expected_hash},
        )
        return True
