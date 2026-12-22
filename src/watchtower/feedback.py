"""Feedback ingestion and anti-forgery verification (Section 3.1).

Converts confirmed outcomes (simulated analyst ground-truth in benchmark harness,
or interactive analyst confirmation via POST /api/feedback) into governed `feedback` rows.
Agent actors are strictly forbidden from self-confirming outcomes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from watchtower.db import Database, iso_utc
from watchtower.ids import feedback_id
from watchtower.lineage import LineageWriter

AGENT_ACTORS = frozenset(
    {
        "login_agent",
        "device_agent",
        "support_agent",
        "transaction_agent",
        "lead_investigator",
        "egate",
        "gate",
    }
)

OUTCOME_REQUIRED_STRENGTH: dict[str, str] = {
    "confirmed_fraud": "strong",
    "confirmed_benign": "strong",
    "step_up_success": "weak",
    "step_up_fail": "weak",
    "unverified": "weak",
}

VALID_SOURCES = frozenset({"ground_truth", "analyst", "subsequent_events"})


@dataclass(frozen=True)
class FeedbackRow:
    feedback_id: str
    decision_id: str | None
    event_id: str | None
    account_id: str | None
    outcome: str
    strength: str
    source: str
    session_k: int | None
    ts: str
    actor: str
    notes: str | None = None


class FeedbackError(ValueError):
    """Raised when a feedback row fails anti-forgery or consistency checks."""


class FeedbackStore:
    def __init__(self, db: Database, lineage: LineageWriter) -> None:
        self.db = db
        self.lineage = lineage
        self._seq = db.count_rows("feedback")

    def _next_id(self, seed: int) -> str:
        self._seq += 1
        while self.get(feedback_id(seed, self._seq)) is not None:
            self._seq += 1
        return feedback_id(seed, self._seq)

    def _decision_exists(self, decision_id: str) -> bool:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT 1 FROM lineage WHERE decision_id = %s LIMIT 1", (decision_id,)
                    )
                    return cur.fetchone() is not None
            row = conn.execute(
                "SELECT 1 FROM lineage WHERE decision_id = ? LIMIT 1", (decision_id,)
            ).fetchone()
            return row is not None

    def _duplicate_exists(self, decision_id: str | None, outcome: str) -> bool:
        if decision_id is None:
            return False
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT 1 FROM feedback WHERE decision_id = %s AND outcome = %s LIMIT 1",
                        (decision_id, outcome),
                    )
                    return cur.fetchone() is not None
            row = conn.execute(
                "SELECT 1 FROM feedback WHERE decision_id = ? AND outcome = ? LIMIT 1",
                (decision_id, outcome),
            ).fetchone()
            return row is not None

    def get(self, fb_id: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM feedback WHERE feedback_id = %s", (fb_id,))
                    row = cur.fetchone()
                    return dict(row) if row else None
            row = conn.execute(
                "SELECT * FROM feedback WHERE feedback_id = ?", (fb_id,)
            ).fetchone()
            return dict(row) if row else None

    def list(self, *, session_k: int | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    if session_k is not None:
                        cur.execute(
                            "SELECT * FROM feedback WHERE session_k = %s ORDER BY ts ASC LIMIT %s",
                            (session_k, limit),
                        )
                    else:
                        cur.execute("SELECT * FROM feedback ORDER BY ts ASC LIMIT %s", (limit,))
                    return [dict(r) for r in cur.fetchall()]
            if session_k is not None:
                rows = conn.execute(
                    "SELECT * FROM feedback WHERE session_k = ? ORDER BY ts ASC LIMIT ?",
                    (session_k, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM feedback ORDER BY ts ASC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def _deny(
        self,
        *,
        trace_id: str,
        actor: str,
        reason: str,
        item: dict[str, Any],
    ) -> None:
        self.lineage.log(
            trace_id=trace_id,
            actor=actor,
            action="feedback_ingest",
            outcome="deny",
            ref_type="event",
            ref_id=item.get("event_id") or item.get("decision_id"),
            detail={"reason": reason, "outcome": item.get("outcome"), "source": item.get("source")},
        )

    def ingest_one(
        self,
        item: dict[str, Any],
        *,
        seed: int = 7,
        session_k: int | None = None,
        source: str = "ground_truth",
        actor: str = "harness",
        trace_id: str = "trc_feedback",
    ) -> FeedbackRow:
        outcome = str(item.get("outcome", ""))
        strength = str(item.get("strength", OUTCOME_REQUIRED_STRENGTH.get(outcome, "")))
        dec_id = item.get("decision_id")
        ev_id = item.get("event_id")
        acct_id = item.get("account_id")
        ts = iso_utc(item.get("ts"))
        notes = item.get("notes")

        # Anti-forgery: agents cannot self-confirm outcomes
        if actor in AGENT_ACTORS:
            self._deny(trace_id=trace_id, actor=actor, reason="SELF_CONFIRM_FORBIDDEN", item=item)
            raise FeedbackError(f"Agent actor {actor!r} cannot self-confirm feedback")

        if source not in VALID_SOURCES:
            self._deny(trace_id=trace_id, actor=actor, reason="INVALID_SOURCE", item=item)
            raise FeedbackError(f"Invalid feedback source: {source!r}")

        req_strength = OUTCOME_REQUIRED_STRENGTH.get(outcome)
        if req_strength is None or strength != req_strength:
            self._deny(trace_id=trace_id, actor=actor, reason="STRENGTH_MISMATCH", item=item)
            raise FeedbackError(f"Outcome {outcome!r} requires strength={req_strength!r}, got {strength!r}")

        if dec_id is not None and not self._decision_exists(str(dec_id)):
            self._deny(trace_id=trace_id, actor=actor, reason="DECISION_NOT_FOUND", item=item)
            raise FeedbackError(f"decision_id not found in lineage: {dec_id!r}")

        if ev_id is not None and not self.db.get_events_by_ids([str(ev_id)]):
            self._deny(trace_id=trace_id, actor=actor, reason="EVENT_NOT_FOUND", item=item)
            raise FeedbackError(f"event_id not found in events: {ev_id!r}")

        if self._duplicate_exists(str(dec_id) if dec_id is not None else None, outcome):
            self._deny(trace_id=trace_id, actor=actor, reason="DUPLICATE_FEEDBACK", item=item)
            raise FeedbackError(f"Duplicate feedback for decision={dec_id!r} outcome={outcome!r}")

        fb_id = self._next_id(seed)
        with self.db.connect() as conn:
            if self.db.backend == "postgres":
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO feedback (
                          feedback_id, decision_id, event_id, account_id, outcome,
                          strength, source, session_k, ts, actor, notes
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (fb_id, dec_id, ev_id, acct_id, outcome, strength, source, session_k, ts, actor, notes),
                    )
                conn.commit()
            else:
                conn.execute(
                    """
                    INSERT INTO feedback (
                      feedback_id, decision_id, event_id, account_id, outcome,
                      strength, source, session_k, ts, actor, notes, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (fb_id, dec_id, ev_id, acct_id, outcome, strength, source, session_k, ts, actor, notes, iso_utc()),
                )
                conn.commit()

        self.lineage.log(
            trace_id=trace_id,
            decision_id=str(dec_id) if dec_id is not None else None,
            actor=actor,
            action="feedback_ingest",
            outcome="ok",
            ref_type="event",
            ref_id=str(ev_id or fb_id),
            detail={"feedback_id": fb_id, "outcome": outcome, "strength": strength, "source": source, "session_k": session_k},
        )
        return FeedbackRow(
            feedback_id=fb_id,
            decision_id=str(dec_id) if dec_id is not None else None,
            event_id=str(ev_id) if ev_id is not None else None,
            account_id=str(acct_id) if acct_id is not None else None,
            outcome=outcome,
            strength=strength,
            source=source,
            session_k=session_k,
            ts=ts,
            actor=actor,
            notes=str(notes) if notes is not None else None,
        )

    def ingest(
        self,
        session_k: int | None,
        outcomes: list[dict[str, Any]],
        *,
        seed: int = 7,
        source: str = "ground_truth",
        actor: str = "harness",
        trace_prefix: str = "trc_fb",
    ) -> list[FeedbackRow]:
        rows: list[FeedbackRow] = []
        for idx, item in enumerate(outcomes, start=1):
            try:
                rows.append(
                    self.ingest_one(
                        item,
                        seed=seed,
                        session_k=session_k,
                        source=source,
                        actor=actor,
                        trace_id=f"{trace_prefix}_s{session_k or 0}_{idx:03d}",
                    )
                )
            except FeedbackError:
                continue
        return rows
