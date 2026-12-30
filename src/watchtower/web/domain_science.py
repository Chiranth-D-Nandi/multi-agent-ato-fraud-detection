"""Prompt 14 Phase 2: Domain Science Core.

Includes:
- Ring detection (bipartite account <-> device/sim/geo graph, union-find, degree caps)
- Sequence novelty (per-account channel -> next-channel transition history)
- Revocation-at-read guard (filters tombstoned, expired, superseded, polarity conflicts)
- Write-time reconciliation (ADD / UPDATE / INVALIDATE / NOOP) with bi-temporal stamps & trust TTLs
- Signal confidence decay + multi-agent corroboration arithmetic
- Synthetic S10 ring takeover scenario (6 accounts, shared device + SIM, staggered burst)
"""

from __future__ import annotations

import hashlib
import math
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

DEVICE_DEGREE_CAP = int(os.getenv("RING_DEVICE_DEGREE_CAP", "25"))
GEO_DEGREE_CAP = int(os.getenv("RING_GEO_DEGREE_CAP", "200"))
BENEFICIARY_DEGREE_CAP = int(os.getenv("RING_BENEFICIARY_DEGREE_CAP", "50"))
LINK_WEIGHTS: dict[str, float] = {
    "beneficiary": 1.0,  # hard link (shared payout destination)
    "sim": 0.95,         # hard link (shared SIM / phone)
    "device": 0.55,      # soft link (shared handset/browser)
    "geo": 0.25,         # soft link (coarse city/IP)
}
TRUST_RANK: dict[str, int] = {"operator": 3, "agent_signal": 2, "user_claim": 1}
UNTRUSTED_TTL_HOURS = float(os.getenv("UNTRUSTED_CLAIM_TTL_HOURS", "24"))
CONFIDENCE_EPSILON = 0.05


def _parse_ts(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    s = str(ts).replace("Z", "+00:00")
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        if x not in self.parent:
            self.parent[x] = x
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def detect_rings(
    events: list[dict[str, Any]],
    *,
    device_cap: int = DEVICE_DEGREE_CAP,
    geo_cap: int = GEO_DEGREE_CAP,
    min_accounts: int = 3,
) -> dict[str, Any]:
    """Detect coordinated fraud rings using bipartite graph + union-find + degree caps."""
    id_to_accounts: dict[tuple[str, str], set[str]] = {}
    account_meta: dict[str, list[datetime]] = {}

    for ev in events:
        acct = str(ev.get("account_id") or ev.get("account") or "")
        if not acct:
            continue
        ts_raw = ev.get("ts")
        if ts_raw:
            account_meta.setdefault(acct, []).append(_parse_ts(ts_raw))
        dev = ev.get("device_id") or ev.get("device")
        if dev:
            id_to_accounts.setdefault(("device", str(dev)), set()).add(acct)
        sim = ev.get("sim") or ev.get("sim_id") or ev.get("phone")
        if sim:
            id_to_accounts.setdefault(("sim", str(sim)), set()).add(acct)
        ben = ev.get("beneficiary") or ev.get("beneficiary_id")
        if ben:
            id_to_accounts.setdefault(("beneficiary", str(ben)), set()).add(acct)
        geo = ev.get("geo")
        if geo:
            id_to_accounts.setdefault(("geo", str(geo)), set()).add(acct)

    uf = _UnionFind()
    excluded_supernodes: list[dict[str, Any]] = []
    qualifying_links: list[tuple[str, str, set[str]]] = []

    for (id_type, id_val), accts in id_to_accounts.items():
        if id_type == "device":
            cap = device_cap
        elif id_type == "geo":
            cap = geo_cap
        elif id_type == "beneficiary":
            cap = BENEFICIARY_DEGREE_CAP
        else:
            cap = 1000
        if len(accts) > cap:
            excluded_supernodes.append({"type": id_type, "id": id_val, "degree": len(accts), "cap": cap})
            continue
        if len(accts) < 2:
            continue
        qualifying_links.append((id_type, id_val, accts))
        ordered = sorted(accts)
        for other in ordered[1:]:
            uf.union(ordered[0], other)

    components_map: dict[str, set[str]] = {}
    for _t, _v, accts in qualifying_links:
        for a in accts:
            root = uf.find(a)
            components_map.setdefault(root, set()).add(a)

    rings: list[dict[str, Any]] = []
    for idx, (_root, accts) in enumerate(sorted(components_map.items(), key=lambda kv: -len(kv[1]))):
        link_types: set[str] = set()
        shared_ids: list[dict[str, str]] = []
        has_hard_link = False
        for t, v, l_accts in qualifying_links:
            if l_accts & accts:
                link_types.add(t)
                shared_ids.append({"type": t, "id": v, "weight": LINK_WEIGHTS.get(t, 0.3)})
                if t in ("sim", "beneficiary") and len(l_accts & accts) >= min_accounts:
                    has_hard_link = True
        qualifies = len(accts) >= min_accounts and (len(link_types) >= 2 or has_hard_link)
        if not qualifies:
            continue
        all_ts = [t for a in accts for t in account_meta.get(a, [])]
        burst_s = round((max(all_ts) - min(all_ts)).total_seconds(), 1) if len(all_ts) >= 2 else 0.0
        weighted_score = round(sum(LINK_WEIGHTS.get(t, 0.3) for t in link_types), 3)
        rings.append(
            {
                "ring_id": f"ring_{idx + 1:03d}",
                "account_count": len(accts),
                "accounts": sorted(accts),
                "link_types": sorted(link_types),
                "hard_link_supernode": has_hard_link,
                "weighted_link_score": weighted_score,
                "link_weights": {t: LINK_WEIGHTS.get(t, 0.3) for t in sorted(link_types)},
                "shared_identifiers": shared_ids[:10],
                "burst_window_s": burst_s,
                "signal": "DEVICE_RING",
            }
        )

    return {
        "ring_count": len(rings),
        "rings": rings,
        "excluded_supernodes": excluded_supernodes,
    }


def get_s10_ring_scenario() -> dict[str, Any]:
    """Synthetic S10 ring takeover scenario (6 accounts, shared device + SIM, staggered burst)."""
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    events: list[dict[str, Any]] = []
    for i in range(6):
        events.append(
            {
                "event_id": f"evt_s10_{i + 1:02d}",
                "account_id": f"acct_ring_{i + 1:02d}",
                "device_id": "dev_ring_shared_99",
                "sim": "sim_ring_hub_01",
                "geo": "NG" if i % 2 == 0 else "UK",
                "channel": "device",
                "event_type": "new_device",
                "amount_usd": 2100.0 + i * 350.0,
                "ts": (base + timedelta(minutes=i * 4)).isoformat(),
            }
        )
    res = detect_rings(events)
    return {
        "id": "S10",
        "name": "Coordinated Ring Takeover (6 accounts)",
        "events": events,
        "ring_detection": res,
        "verdict": "BLOCK" if res["ring_count"] >= 1 else "ALLOW",
    }


class SequenceNoveltyTracker:
    """Tracks per-account channel -> next-channel transitions to emit SEQUENCE_ANOMALY."""

    def __init__(self, min_history: int = 5) -> None:
        self.min_history = min_history
        self._last_channel: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        self._transitions: dict[str, set[tuple[str, str]]] = {}

    def observe(self, account: str, channel: str) -> dict[str, Any] | None:
        prev = self._last_channel.get(account)
        seen_count = self._counts.get(account, 0)
        self._counts[account] = seen_count + 1
        self._last_channel[account] = channel
        if prev is None:
            return None
        pair = (prev, channel)
        hist = self._transitions.setdefault(account, set())
        anomaly = seen_count >= self.min_history and pair not in hist
        hist.add(pair)
        if anomaly:
            return {
                "kind": "SEQUENCE_ANOMALY",
                "account": account,
                "transition": f"{prev}->{channel}",
                "history_events": seen_count,
            }
        return None


def apply_revocation_guard(
    facts: list[dict[str, Any]],
    *,
    at_ts: str | datetime | None = None,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Read-time guard withholding revoked, tombstoned, expired, superseded, or conflicting facts."""
    now = _parse_ts(at_ts) if at_ts else datetime.now(UTC)
    allowed: list[dict[str, Any]] = []
    withheld_ids: list[str] = []

    for f in facts:
        fid = str(f.get("id") or f.get("memory_id") or f.get("pattern_id") or "unknown")
        revoked = bool(f.get("revoked") or f.get("revoked_at") or f.get("tombstoned"))
        superseded = bool(f.get("superseded_by"))
        invalidated = bool(f.get("invalidated_at"))
        valid_to = f.get("valid_until") or f.get("valid_to")
        expired = bool(valid_to and _parse_ts(valid_to) <= now)
        ttl_exp = f.get("ttl_expires_at")
        ttl_dead = bool(ttl_exp and _parse_ts(ttl_exp) <= now)
        if revoked or superseded or invalidated or expired or ttl_dead:
            withheld_ids.append(fid)
            continue
        allowed.append(f)

    # Polarity conflict resolution: keep highest trust, withhold lower opposing facts
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in allowed:
        key = (str(f.get("account") or ""), str(f.get("key") or f.get("kind") or ""))
        by_key.setdefault(key, []).append(f)

    final_allowed: list[dict[str, Any]] = []
    for _key, group in by_key.items():
        polarities = {str(g.get("polarity") or "risk") for g in group}
        if len(polarities) > 1:
            ranked = sorted(group, key=lambda x: TRUST_RANK.get(str(x.get("source_trust") or "agent_signal"), 1), reverse=True)
            final_allowed.append(ranked[0])
            for dropped in ranked[1:]:
                withheld_ids.append(str(dropped.get("id") or dropped.get("memory_id") or "conflict"))
        else:
            final_allowed.extend(group)

    return final_allowed, len(withheld_ids), withheld_ids


@dataclass
class ReconciledFact:
    id: str
    account: str
    kind: str
    key: str
    text: str
    polarity: str
    source_trust: str
    text_hash: str
    valid_from: str
    valid_until: str | None = None
    invalidated_at: str | None = None
    ttl_expires_at: str | None = None
    merge_count: int = 1
    meta: dict[str, Any] = field(default_factory=dict)


class MemoryReconciler:
    """Bi-temporal write-time reconciliation: ADD / UPDATE / INVALIDATE / NOOP."""

    def __init__(self) -> None:
        self.facts: list[ReconciledFact] = []

    def write(
        self,
        *,
        account: str,
        kind: str,
        key: str,
        text: str,
        polarity: str = "risk",
        source_trust: str = "agent_signal",
        ts: str | datetime | None = None,
    ) -> dict[str, Any]:
        now = _parse_ts(ts) if ts else datetime.now(UTC)
        now_iso = now.isoformat()
        h = hashlib.sha256(f"{account}|{kind}|{key}|{text}|{polarity}".encode()).hexdigest()[:16]
        ttl = (now + timedelta(hours=UNTRUSTED_TTL_HOURS)).isoformat() if source_trust == "user_claim" else None

        for f in self.facts:
            if f.invalidated_at is not None:
                continue
            if f.text_hash == h:
                return {"op": "NOOP", "fact_id": f.id}
            if f.account == account and f.kind == kind and f.key == key:
                if f.polarity != polarity:
                    f.valid_until = now_iso
                    f.invalidated_at = now_iso
                    new_f = ReconciledFact(
                        id=f"fact_{h[:8]}",
                        account=account,
                        kind=kind,
                        key=key,
                        text=text,
                        polarity=polarity,
                        source_trust=source_trust,
                        text_hash=h,
                        valid_from=now_iso,
                        ttl_expires_at=ttl,
                    )
                    self.facts.append(new_f)
                    return {"op": "INVALIDATE", "invalidated_id": f.id, "fact_id": new_f.id, "valid_until": now_iso}
                f.merge_count += 1
                f.text = text
                return {"op": "UPDATE", "fact_id": f.id, "merge_count": f.merge_count}

        new_f = ReconciledFact(
            id=f"fact_{h[:8]}",
            account=account,
            kind=kind,
            key=key,
            text=text,
            polarity=polarity,
            source_trust=source_trust,
            text_hash=h,
            valid_from=now_iso,
            ttl_expires_at=ttl,
        )
        self.facts.append(new_f)
        return {"op": "ADD", "fact_id": new_f.id, "ttl_expires_at": ttl}


def compute_signal_confidence(
    *,
    base: float,
    age_hours: float,
    half_life_hours: float = 24.0,
    corroborating_agents: int = 1,
    corroboration_cap: float = 1.6,
) -> dict[str, Any]:
    """Compute decayed + corroborated confidence weight with full trace arithmetic."""
    decay = math.pow(0.5, max(0.0, age_hours) / max(0.01, half_life_hours))
    corr_raw = 1.0 + 0.25 * max(0, corroborating_agents - 1)
    corr = min(corroboration_cap, corr_raw)
    weight = round(base * decay * corr, 4)
    return {
        "base": round(base, 4),
        "age_hours": round(age_hours, 2),
        "half_life_hours": half_life_hours,
        "decay_factor": round(decay, 4),
        "corroborating_agents": corroborating_agents,
        "corroboration_factor": round(corr, 4),
        "weight": weight,
        "active": weight >= CONFIDENCE_EPSILON,
    }
