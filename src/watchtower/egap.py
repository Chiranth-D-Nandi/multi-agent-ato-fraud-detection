"""Evidence-Gated Anti-Poisoning (EGAP) — Section 2.6.1.

Every memory write to the `signals` datapack passes through 7 ordered checks:
  1. Citation format ([evt:evt_...], 1..5 IDs)
  2. Existence in SQL events table
  3. Kind <-> event_type consistency
  4. Timestamp window (|ts - max(event.ts)| <= gate_ts_window_min)
  5. Cross-field consistency (shared account_id OR DEVICE_ANOMALY shared device_id)
  6. PII filter (email/phone/SSN/card)
  7. Duplicate hash check (signals.text_hash)
First failure refuses write, logs lineage(gate_deny), writes tombstone, emits refusal card.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from watchtower.adapters.base import MekoAdapter
from watchtower.db import Database, iso_utc, parse_iso
from watchtower.ids import EVENT_ID_RE, normalize_text_hash, sha256_text, signal_id
from watchtower.lineage import LineageWriter
from watchtower.tombstones import TombstoneStore

KIND_ALLOWED_EVENT_TYPES: dict[str, frozenset[str]] = {
    "LOGIN_ANOMALY": frozenset({"login_fail", "login_success", "new_device", "geo_change"}),
    "DEVICE_ANOMALY": frozenset({"new_device", "login_success", "password_reset_request"}),
    "GEO_ANOMALY": frozenset({"geo_change", "login_success", "password_reset_request"}),
    "SUPPORT_RISK": frozenset(
        {"support_contact", "support_verification", "password_reset_request", "password_reset_confirm"}
    ),
    "TXN_ANOMALY": frozenset({"small_txn", "txn_attempt", "payout_attempt"}),
}

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")


def has_pii(text: str) -> str | None:
    for label, rx in (
        ("email", EMAIL_RE),
        ("ssn", SSN_RE),
        ("card", CARD_RE),
        ("phone", PHONE_RE),
    ):
        if rx.search(text):
            return label
    return None


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    reason: str
    memory_id: str | None = None
    signal_id: str | None = None
    tombstone_id: str | None = None
    trace_card_id: str | None = None


class EGAPGate:
    def __init__(
        self,
        *,
        db: Database,
        lineage: LineageWriter,
        tombstones: TombstoneStore,
        ts_window_min: int = 15,
    ) -> None:
        self.db = db
        self.lineage = lineage
        self.tombstones = tombstones
        self.ts_window_min = ts_window_min
        self._sig_seq = self.db.count_rows("signals")

    def _next_signal_id(self, seed: int) -> str:
        self._sig_seq += 1
        return signal_id(seed, self._sig_seq)

    def _deny(
        self,
        *,
        adapter: MekoAdapter,
        datapack_id: str,
        reason: str,
        tombstone_reason: str,
        detail_msg: str,
        kind: str,
        text: str,
        event_ids: list[str],
        ts: str,
        agent: str,
        trace_id: str,
        decision_id: str | None,
    ) -> GateResult:
        payload_hash = sha256_text(text)
        tmb_id = self.tombstones.create(
            layer="l1",
            ref_type="signal",
            ref_id=f"ref_{payload_hash[:8]}",
            reason_code=tombstone_reason,
            reason_detail=f"{reason}: {detail_msg}",
            content={
                "kind": kind,
                "text": text,
                "event_ids": event_ids,
                "ts": ts,
                "agent": agent,
                "trace_id": trace_id,
            },
        )
        self.lineage.log(
            trace_id=trace_id,
            decision_id=decision_id,
            actor="egate",
            action="gate_deny",
            outcome="deny",
            ref_type="tombstone",
            ref_id=tmb_id,
            detail={
                "reason": reason,
                "message": detail_msg,
                "payload_hash": payload_hash,
                "kind": kind,
                "event_ids": event_ids,
            },
        )
        card = {
            "trace_id": trace_id,
            "decision_id": decision_id or f"deny_{trace_id}",
            "artifact_id": f"card_deny_{payload_hash[:10]}",
            "action": "DENY",
            "summary": f"We DENIED memory write ({kind}) because {reason}; 1 gate check stopped it.",
            "reason": reason,
            "detail": detail_msg,
            "evidence": event_ids,
            "tombstone_id": tmb_id,
        }
        card_id = adapter.trace_emit(datapack_id, card)
        return GateResult(
            allowed=False,
            reason=reason,
            tombstone_id=tmb_id,
            trace_card_id=card_id,
        )

    def gate_add_signal(
        self,
        adapter: MekoAdapter,
        *,
        kind: str,
        text: str,
        event_ids: list[str],
        ts: str,
        agent: str,
        trace_id: str,
        datapack_id: str,
        seed: int | None = None,
        decision_id: str | None = None,
        tags: list[str] | None = None,
    ) -> GateResult:
        # 1. Citation format
        if not (0 < len(event_ids) <= 5):
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="CITATION_COUNT",
                tombstone_reason="GATE_DENY", detail_msg="event_ids must have length 1..5",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )
        cited_in_text = set(EVENT_ID_RE.findall(text))
        for eid in event_ids:
            if f"[evt:{eid}]" not in text or eid not in cited_in_text:
                return self._deny(
                    adapter=adapter, datapack_id=datapack_id, reason="CITATION_FORMAT",
                    tombstone_reason="GATE_DENY", detail_msg=f"Missing [evt:{eid}] citation in text",
                    kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                    trace_id=trace_id, decision_id=decision_id,
                )

        # 2. Existence in events table
        rows = self.db.get_events_by_ids(event_ids, seed=seed)
        if len(rows) != len(set(event_ids)):
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="NOT_FOUND",
                tombstone_reason="GATE_DENY", detail_msg="One or more cited event_ids do not exist",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )

        # 3. Kind <-> event_type consistency
        allowed_types = KIND_ALLOWED_EVENT_TYPES.get(kind)
        if not allowed_types:
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="UNKNOWN_KIND",
                tombstone_reason="GATE_DENY", detail_msg=f"Unknown signal kind: {kind}",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )
        for r in rows:
            if r["event_type"] not in allowed_types:
                return self._deny(
                    adapter=adapter, datapack_id=datapack_id, reason="KIND_MISMATCH",
                    tombstone_reason="GATE_DENY",
                    detail_msg=f"{kind} cannot cite event_type={r['event_type']}",
                    kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                    trace_id=trace_id, decision_id=decision_id,
                )

        # 4. Timestamp window
        mem_dt = parse_iso(ts)
        max_ev_dt = max(parse_iso(r["ts"]) for r in rows)
        delta_min = abs((mem_dt - max_ev_dt).total_seconds()) / 60.0
        if delta_min > self.ts_window_min:
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="TS_WINDOW",
                tombstone_reason="GATE_DENY",
                detail_msg=f"delta={delta_min:.1f}m exceeds {self.ts_window_min}m",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )

        # 5. Cross-field consistency
        accounts = {r["account_id"] for r in rows}
        devices = {r.get("device_id") for r in rows if r.get("device_id")}
        if len(accounts) > 1 and not (kind == "DEVICE_ANOMALY" and len(devices) == 1):
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="CROSS_FIELD",
                tombstone_reason="GATE_DENY",
                detail_msg="Cited events span multiple accounts without shared device_id",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )

        # 6. PII filter
        pii_kind = has_pii(text)
        if pii_kind is not None:
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="PII_FILTER",
                tombstone_reason="PRIVACY_FILTER",
                detail_msg=f"Detected potential {pii_kind} pattern in signal text",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )

        # 7. Duplicate hash
        text_hash = normalize_text_hash(text)
        if self.db.signal_hash_exists(text_hash):
            return self._deny(
                adapter=adapter, datapack_id=datapack_id, reason="DUPLICATE",
                tombstone_reason="DUPLICATE",
                detail_msg="Normalized signal text already exists in signals table",
                kind=kind, text=text, event_ids=event_ids, ts=ts, agent=agent,
                trace_id=trace_id, decision_id=decision_id,
            )

        # 8. Allow write
        mem_tags = list(tags or [kind.lower(), agent])
        for aid in accounts:
            if aid not in mem_tags:
                mem_tags.append(aid)
        mem_id = adapter.memory_add(
            datapack_id,
            text,
            kind=kind,
            tags=mem_tags,
            evidence=list(event_ids),
        )
        eff_seed = seed if seed is not None else int(rows[0]["seed"])
        sig_id = self._next_signal_id(eff_seed)
        self.db.insert_signal(
            {
                "signal_id": sig_id,
                "memory_id": mem_id,
                "kind": kind,
                "event_ids": list(event_ids),
                "ts": iso_utc(ts),
                "agent": agent,
                "text": text,
                "text_hash": text_hash,
            }
        )
        self.lineage.log(
            trace_id=trace_id,
            decision_id=decision_id,
            actor="egate",
            action="gate_allow",
            outcome="ok",
            ref_type="memory",
            ref_id=mem_id,
            detail={"signal_id": sig_id, "kind": kind, "event_ids": event_ids},
        )
        self.lineage.log(
            trace_id=trace_id,
            decision_id=decision_id,
            actor=agent,
            action="memory_add",
            outcome="ok",
            ref_type="memory",
            ref_id=mem_id,
            detail={"datapack": "signals", "signal_id": sig_id},
        )
        return GateResult(allowed=True, reason="OK", memory_id=mem_id, signal_id=sig_id)
