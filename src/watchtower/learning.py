"""Governed learning loop: candidate proposal, gate, approval binding, promotion (Section 3.2–3.3)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from watchtower.adapters.base import MekoAdapter
from watchtower.bpv import BPVManager
from watchtower.db import Database, iso_utc
from watchtower.egap import has_pii
from watchtower.feedback import AGENT_ACTORS, OUTCOME_REQUIRED_STRENGTH, FeedbackStore
from watchtower.ids import EVENT_ID_RE, candidate_id, normalize_text_hash, pattern_id
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager
from watchtower.tombstones import TombstoneStore


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    proposed_by: str
    kind: str
    text: str
    evidence_event_ids: list[str]
    feedback_ids: list[str]
    status: str
    session_k: int | None = None
    gate_reason: str | None = None
    approval_id: str | None = None
    pattern_id: str | None = None


@dataclass(frozen=True)
class LearningGateResult:
    allowed: bool
    reason: str
    tombstone_id: str | None = None


class LearningManager:
    def __init__(
        self,
        *,
        db: Database,
        lineage: LineageWriter,
        tombstones: TombstoneStore,
        bpv: BPVManager,
        revocation: RevocationManager,
        feedback: FeedbackStore,
    ) -> None:
        self.db = db
        self.lineage = lineage
        self.tombstones = tombstones
        self.bpv = bpv
        self.revocation = revocation
        self.feedback = feedback
        self._cand_seq = db.count_rows("learning_candidates")
        self._pat_seq = db.count_rows("patterns")

    def _next_candidate_id(self, seed: int) -> str:
        self._cand_seq += 1
        while self.get(candidate_id(seed, self._cand_seq)) is not None:
            self._cand_seq += 1
        return candidate_id(seed, self._cand_seq)

    def _next_pattern_id(self, seed: int) -> str:
        self._pat_seq += 1
        return pattern_id(seed, self._pat_seq)

    def _row_to_candidate(self, row: Any) -> Candidate:
        d = dict(row)
        ev_ids = d.get("evidence_event_ids")
        fb_ids = d.get("feedback_ids")
        if isinstance(ev_ids, str):
            ev_ids = json.loads(ev_ids)
        if isinstance(fb_ids, str):
            fb_ids = json.loads(fb_ids)
        return Candidate(
            candidate_id=d["candidate_id"],
            proposed_by=d["proposed_by"],
            kind=d["kind"],
            text=d["text"],
            evidence_event_ids=list(ev_ids or []),
            feedback_ids=list(fb_ids or []),
            status=d["status"],
            session_k=d.get("session_k"),
            gate_reason=d.get("gate_reason"),
            approval_id=d.get("approval_id"),
            pattern_id=d.get("pattern_id"),
        )

    def get(self, cid: str) -> Candidate | None:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM learning_candidates WHERE candidate_id = %s", (cid,))
                    row = cur.fetchone()
                    return self._row_to_candidate(row) if row else None
            row = conn.execute(
                "SELECT * FROM learning_candidates WHERE candidate_id = ?", (cid,)
            ).fetchone()
            return self._row_to_candidate(row) if row else None

    def list(self, *, status: str | None = None) -> list[Candidate]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    if status:
                        cur.execute(
                            "SELECT * FROM learning_candidates WHERE status = %s ORDER BY created_at ASC",
                            (status,),
                        )
                    else:
                        cur.execute("SELECT * FROM learning_candidates ORDER BY created_at ASC")
                    return [self._row_to_candidate(r) for r in cur.fetchall()]
            if status:
                rows = conn.execute(
                    "SELECT * FROM learning_candidates WHERE status = ? ORDER BY created_at ASC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM learning_candidates ORDER BY created_at ASC"
                ).fetchall()
            return [self._row_to_candidate(r) for r in rows]

    def propose(
        self,
        *,
        seed: int = 7,
        proposed_by: str,
        kind: str,
        text: str,
        evidence_event_ids: list[str],
        feedback_ids: list[str],
        session_k: int | None = None,
        trace_id: str = "trc_propose",
    ) -> Candidate:
        cid = self._next_candidate_id(seed)
        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO learning_candidates (
                          candidate_id, proposed_by, kind, text, evidence_event_ids,
                          feedback_ids, status, session_k
                        ) VALUES (%s, %s, %s, %s, %s, %s, 'pending', %s)
                        """,
                        (cid, proposed_by, kind, text, evidence_event_ids, feedback_ids, session_k),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO learning_candidates (
                      candidate_id, proposed_by, kind, text, evidence_event_ids,
                      feedback_ids, status, session_k, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (
                        cid,
                        proposed_by,
                        kind,
                        text,
                        json.dumps(evidence_event_ids),
                        json.dumps(feedback_ids),
                        session_k,
                        now,
                    ),
                )
                conn.commit()
        self.lineage.log(
            trace_id=trace_id,
            actor=proposed_by,
            action="candidate_propose",
            outcome="ok",
            ref_type="pattern",
            ref_id=cid,
            detail={"kind": kind, "evidence_event_ids": evidence_event_ids, "feedback_ids": feedback_ids, "session_k": session_k},
        )
        return self.get(cid)  # type: ignore[return-value]

    def _existing_pattern_hashes(self) -> set[str]:
        hashes: set[str] = set()
        for p in self.bpv.list_all():
            body = p["text"]
            # Strip BPV header if present so duplicate checks compare semantic body
            if "]" in body and body.startswith("[P:"):
                parts = body.split("] ", 4)
                if len(parts) == 5:
                    body = parts[4]
            hashes.add(normalize_text_hash(body))
        return hashes

    def gate(self, candidate: Candidate) -> LearningGateResult:
        """Ordered learning gate checks (Section 3.2)."""
        fb_ids = list(dict.fromkeys(candidate.feedback_ids))
        if not fb_ids:
            return LearningGateResult(False, "INSUFFICIENT_FEEDBACK")

        strong = 0
        weak = 0
        for fid in fb_ids:
            row = self.feedback.get(fid)
            if row is None:
                return LearningGateResult(False, "FORGED_FEEDBACK")
            if row["actor"] in AGENT_ACTORS:
                return LearningGateResult(False, "FORGED_FEEDBACK")
            req_strength = OUTCOME_REQUIRED_STRENGTH.get(row["outcome"])
            if req_strength != row["strength"]:
                return LearningGateResult(False, "FORGED_FEEDBACK")
            if row["outcome"] == "unverified":
                continue
            if row["strength"] == "strong":
                strong += 1
            else:
                weak += 1

        if strong < 1 and weak < 2:
            return LearningGateResult(False, "INSUFFICIENT_FEEDBACK")

        # Citation format + existence (EGAP checks 1–2)
        ev_ids = list(dict.fromkeys(candidate.evidence_event_ids))
        if not ev_ids:
            return LearningGateResult(False, "NOT_FOUND")
        cited = set(EVENT_ID_RE.findall(candidate.text))
        for eid in ev_ids:
            if f"[evt:{eid}]" not in candidate.text or eid not in cited:
                return LearningGateResult(False, "NOT_FOUND")
        rows = self.db.get_events_by_ids(ev_ids)
        if len(rows) != len(ev_ids):
            return LearningGateResult(False, "NOT_FOUND")

        # PII regex on text
        if has_pii(candidate.text) is not None:
            return LearningGateResult(False, "PII_FILTER")

        # Duplicate text-hash against existing patterns (skip for refinements targeting supersession)
        if candidate.kind == "NEW_PATTERN" and normalize_text_hash(candidate.text) in self._existing_pattern_hashes():
            return LearningGateResult(False, "DUPLICATE")

        return LearningGateResult(True, "OK")

    def reject(
        self,
        candidate: Candidate,
        *,
        reason: str,
        detail: str = "",
        trace_id: str = "trc_reject",
    ) -> str:
        tmb_reason = "PRIVACY_FILTER" if reason == "PII_FILTER" else "GATE_DENY"
        tmb_id = self.tombstones.create(
            layer="l1",
            ref_type="pattern",
            ref_id=candidate.candidate_id,
            reason_code=tmb_reason,
            reason_detail=f"{reason}: {detail}" if detail else reason,
            content={
                "candidate_id": candidate.candidate_id,
                "kind": candidate.kind,
                "text": candidate.text,
                "evidence_event_ids": candidate.evidence_event_ids,
                "feedback_ids": candidate.feedback_ids,
            },
        )
        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE learning_candidates SET status='rejected', gate_reason=%s, decided_at=%s WHERE candidate_id=%s",
                        (reason, now, candidate.candidate_id),
                    )
                conn.commit()
            else:
                conn.execute(
                    "UPDATE learning_candidates SET status='rejected', gate_reason=?, decided_at=? WHERE candidate_id=?",
                    (reason, now, candidate.candidate_id),
                )
                conn.commit()
        self.lineage.log(
            trace_id=trace_id,
            actor="gate",
            action="candidate_reject",
            outcome="deny",
            ref_type="tombstone",
            ref_id=tmb_id,
            detail={"candidate_id": candidate.candidate_id, "reason": reason, "detail": detail},
        )
        return tmb_id

    def approve(
        self,
        adapter: MekoAdapter,
        candidate: Candidate,
        *,
        datapack_id: str,
        seed: int = 7,
        trace_id: str = "trc_approve",
        decider: str = "gate",
        valid_from: str | None = None,
        supersede_pattern_id: str | None = None,
    ) -> str:
        gate_res = self.gate(candidate)
        if not gate_res.allowed:
            self.reject(candidate, reason=gate_res.reason, trace_id=trace_id)
            raise ValueError(f"Candidate {candidate.candidate_id} denied by learning gate: {gate_res.reason}")

        pat_id = self._next_pattern_id(seed)
        req = {
            "candidate_id": candidate.candidate_id,
            "pattern_id": pat_id,
            "evidence_event_ids": candidate.evidence_event_ids,
            "feedback_ids": candidate.feedback_ids,
            "datapack": "patterns",
        }
        apr_id, _ = self.revocation.create_approval(trace_id, req)
        self.revocation.verify_and_consume_approval(
            approval_id_val=apr_id,
            trace_id=trace_id,
            request=req,
            decider=decider,
        )

        if supersede_pattern_id is not None:
            self.bpv.supersede(
                adapter,
                datapack_id=datapack_id,
                old_pattern_id=supersede_pattern_id,
                new_pattern_id=pat_id,
                new_body=candidate.text,
                new_evidence_event_ids=candidate.evidence_event_ids,
                at_ts=valid_from,
                created_by="lead_investigator",
                trace_id=trace_id,
            )
        else:
            self.bpv.promote(
                adapter,
                datapack_id=datapack_id,
                pattern_id=pat_id,
                body=candidate.text,
                evidence_event_ids=candidate.evidence_event_ids,
                valid_from=valid_from,
                created_by="lead_investigator",
                trace_id=trace_id,
            )

        now = iso_utc()
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE learning_candidates
                        SET status='approved', approval_id=%s, pattern_id=%s, decided_at=%s
                        WHERE candidate_id=%s
                        """,
                        (apr_id, pat_id, now, candidate.candidate_id),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    UPDATE learning_candidates
                    SET status='approved', approval_id=?, pattern_id=?, decided_at=?
                    WHERE candidate_id=?
                    """,
                    (apr_id, pat_id, now, candidate.candidate_id),
                )
                conn.commit()

        self.lineage.log(
            trace_id=trace_id,
            actor=decider,
            action="candidate_approve",
            outcome="ok",
            ref_type="pattern",
            ref_id=pat_id,
            detail={
                "candidate_id": candidate.candidate_id,
                "approval_id": apr_id,
                "proposed_by": candidate.proposed_by,
                "feedback_ids": candidate.feedback_ids,
                "session_k": candidate.session_k,
                "supersede_pattern_id": supersede_pattern_id,
            },
        )
        return pat_id
