"""Dimension 3: Non-monotonic belief revision & contradiction forensics (MVPs 21-30)."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SOURCE_RANK: dict[str, float] = {
    "analyst_verified": 1.0,
    "sql_evidence": 0.92,
    "chargeback_confirmed": 0.90,
    "agent_consensus": 0.78,
    "tool_output": 0.45,
    "external_feed": 0.30,
}


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass
class BeliefFact:
    fact_id: str
    subject: str
    predicate: str
    value: str
    source: str
    valid_from: str
    valid_to: str | None = None
    last_verified_at: str | None = None
    evidence: list[str] = field(default_factory=list)
    decision_ids: list[str] = field(default_factory=list)


class BeliefRevisionEngine:
    """Dedicated Dimension 3 engine implementing MVPs 21-30."""

    def __init__(self) -> None:
        self.facts: dict[str, BeliefFact] = {}
        self.revision_log: list[dict[str, Any]] = []  # MVP 25: append-only log
        self.snapshots: dict[str, dict[str, BeliefFact]] = {}

    def assert_fact(self, fact: BeliefFact, reason_code: str = "initial_ingest") -> list[str]:
        conflicts = self.detect_contradictions(fact)
        self.facts[fact.fact_id] = fact
        self.revision_log.append(
            {
                "fact_id": fact.fact_id,
                "subject": fact.subject,
                "predicate": fact.predicate,
                "value": fact.value,
                "reason_code": reason_code,
                "conflicts": [c.fact_id for c in conflicts],
                "ts": datetime.now(UTC).isoformat(),
            }
        )
        return [c.fact_id for c in conflicts]

    # MVP 21: Contradiction Detector
    def detect_contradictions(self, candidate: BeliefFact) -> list[BeliefFact]:
        return [
            f
            for f in self.facts.values()
            if f.fact_id != candidate.fact_id
            and f.subject == candidate.subject
            and f.predicate == candidate.predicate
            and f.value != candidate.value
            and f.valid_to is None
        ]

    # MVP 22: Temporal Validity Windows
    def active_at(self, at_iso: str, subject: str | None = None) -> list[BeliefFact]:
        t = _parse_iso(at_iso)
        out: list[BeliefFact] = []
        for f in self.facts.values():
            if subject is not None and f.subject != subject:
                continue
            vf = _parse_iso(f.valid_from)
            vt = _parse_iso(f.valid_to) if f.valid_to else None
            if vf <= t and (vt is None or t < vt):
                out.append(f)
        return out

    # MVP 23: Conflict Resolution Trees
    def conflict_resolution_tree(self, subject: str, predicate: str) -> dict[str, Any]:
        matching = [
            f for f in self.facts.values() if f.subject == subject and f.predicate == predicate
        ]
        ranked = self.rank_sources(matching)
        winner = ranked[0].fact_id if ranked else None
        return {
            "subject": subject,
            "predicate": predicate,
            "claims": [{"fact_id": f.fact_id, "value": f.value, "source": f.source} for f in matching],
            "evidence": sorted({e for f in matching for e in f.evidence}),
            "resolution": winner,
        }

    # MVP 24: "What Changed?" Diff (plain English)
    def what_changed_diff(self, snap_a: str, snap_b: str) -> list[str]:
        a = self.snapshots.get(snap_a, {})
        b = self.snapshots.get(snap_b, {})
        lines: list[str] = []
        for fid in sorted(set(a) | set(b)):
            if fid not in a:
                lines.append(f"Added fact {fid}: {b[fid].subject}.{b[fid].predicate}={b[fid].value}.")
            elif fid not in b:
                lines.append(f"Removed fact {fid}.")
            elif a[fid].value != b[fid].value or a[fid].valid_to != b[fid].valid_to:
                lines.append(
                    f"Revised fact {fid}: {a[fid].value} -> {b[fid].value} (valid_to={b[fid].valid_to})."
                )
        return lines

    # MVP 26: Source-Conflict Ranker
    def rank_sources(self, facts: list[BeliefFact]) -> list[BeliefFact]:
        def _key(f: BeliefFact) -> tuple[float, int, str]:
            return (SOURCE_RANK.get(f.source, 0.2), len(f.evidence), f.valid_from)

        return sorted(facts, key=_key, reverse=True)

    # MVP 27: Fraud-Claim Triangulation
    def triangulate(
        self,
        *,
        device_mismatch: bool,
        sim_swap: bool,
        geo_jump: bool,
        velocity_spike: bool,
    ) -> dict[str, Any]:
        corroborated = sum([device_mismatch, sim_swap, geo_jump, velocity_spike])
        verdict = "BLOCK" if corroborated >= 3 else ("STEP_UP" if corroborated == 2 else "ALLOW")
        return {"corroborated_count": corroborated, "verdict": verdict}

    # MVP 28: Stale-Fact Alarm
    def stale_facts(self, now_iso: str, max_age_days: int = 30) -> list[str]:
        now = _parse_iso(now_iso)
        cutoff = now - timedelta(days=max_age_days)
        stale: list[str] = []
        for f in self.facts.values():
            if f.valid_to is not None:
                continue
            ref = _parse_iso(f.last_verified_at or f.valid_from)
            if ref < cutoff:
                stale.append(f.fact_id)
        return sorted(stale)

    # MVP 29: Revision Impact Preview
    def preview_revision_impact(self, fact_id: str) -> list[str]:
        fact = self.facts.get(fact_id)
        if not fact:
            return []
        return sorted(set(fact.decision_ids))

    # MVP 30: Belief State Snapshot / Restore
    def snapshot(self, name: str) -> int:
        self.snapshots[name] = copy.deepcopy(self.facts)
        return len(self.snapshots[name])

    def restore(self, name: str) -> None:
        self.facts = copy.deepcopy(self.snapshots[name])
