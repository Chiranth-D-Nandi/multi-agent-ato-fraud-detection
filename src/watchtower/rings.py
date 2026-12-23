"""Explainable SQL fraud-ring linkage (Phase 3 Feature B — no graph-ML, no label reads)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from watchtower.db import Database


@dataclass(frozen=True)
class RingHit:
    ring_id: str
    kind: str  # device | ip
    key: str   # device_id or ip
    accounts: int
    members: list[str]
    first_seen: str
    last_seen: str
    sql_query: str


def find_rings(
    db: Database,
    *,
    account_id: str | None = None,
    device_id: str | None = None,
    ip: str | None = None,
    ts: str,
    min_accounts: int = 3,
    seed: int | None = None,
) -> list[RingHit]:
    """Return device/IP co-occurrence rings matching the account/device/IP within window."""
    hits: list[RingHit] = []

    dev_rows: list[dict[str, Any]] = db.q8_device_ring(ts, min_accounts=min_accounts)
    for r in dev_rows:
        members = list(r["members"])
        if (
            (account_id is not None and account_id in members)
            or (device_id is not None and r["device_id"] == device_id)
            or (account_id is None and device_id is None)
        ):
            hits.append(
                RingHit(
                    ring_id=f"ring:{r['device_id']}:{r['accounts']}accts",
                    kind="device",
                    key=str(r["device_id"]),
                    accounts=int(r["accounts"]),
                    members=members,
                    first_seen=str(r["first_seen"]),
                    last_seen=str(r["last_seen"]),
                    sql_query="q8_device_ring",
                )
            )

    ip_rows: list[dict[str, Any]] = db.q8_ip_ring(ts, min_accounts=min_accounts)
    for r in ip_rows:
        members = list(r["members"])
        if (
            (account_id is not None and account_id in members)
            or (ip is not None and r["ip"] == ip)
            or (account_id is None and ip is None)
        ):
            hits.append(
                RingHit(
                    ring_id=f"ring:{r['ip']}:{r['accounts']}accts",
                    kind="ip",
                    key=str(r["ip"]),
                    accounts=int(r["accounts"]),
                    members=members,
                    first_seen=str(r["first_seen"]),
                    last_seen=str(r["last_seen"]),
                    sql_query="q8_ip_ring",
                )
            )

    hits.sort(key=lambda h: (-h.accounts, h.ring_id))
    return hits


def find_promo_rings(
    events: list[dict[str, Any]],
    *,
    min_accounts: int = 3,
) -> list[RingHit]:
    """F2: Explainable SQLite/in-memory promo-abuse ring detection matching q9_promo_ring.sql."""
    import json
    import sqlite3

    con = sqlite3.connect(":memory:")
    con.execute(
        "CREATE TABLE promo_events (event_id TEXT, ts TEXT, account_id TEXT, event_type TEXT, promo_code TEXT, referrer TEXT)"
    )
    rows_to_insert = []
    for ev in events:
        if ev.get("event_type") not in ("promo_redeem", "coupon_stack", "referral_bonus"):
            continue
        payload = ev.get("payload") or {}
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                payload = {}
        code = payload.get("promo_code") or ev.get("promo_code")
        referrer = payload.get("referrer") or ev.get("referrer")
        if code:
            rows_to_insert.append(
                (str(ev.get("event_id", "")), str(ev.get("ts", "")), str(ev.get("account_id", "")), str(ev.get("event_type", "")), str(code), str(referrer or ""))
            )
    if rows_to_insert:
        con.executemany("INSERT INTO promo_events VALUES (?, ?, ?, ?, ?, ?)", rows_to_insert)

    sql_rows = con.execute(
        """
        SELECT promo_code,
               count(DISTINCT account_id) AS accounts,
               group_concat(DISTINCT account_id) AS members,
               min(ts) AS first_seen,
               max(ts) AS last_seen
        FROM promo_events
        GROUP BY promo_code
        HAVING count(DISTINCT account_id) >= ?
        ORDER BY accounts DESC, promo_code ASC
        """,
        (min_accounts,),
    ).fetchall()
    con.close()

    hits: list[RingHit] = []
    for r in sql_rows:
        members = sorted(set(str(r[2]).split(","))) if r[2] else []
        hits.append(
            RingHit(
                ring_id=f"ring:promo:{r[0]}:{r[1]}accts",
                kind="promo",
                key=str(r[0]),
                accounts=int(r[1]),
                members=members,
                first_seen=str(r[3]),
                last_seen=str(r[4]),
                sql_query="q9_promo_ring",
            )
        )
    return hits


def render_ring_svg(hit: RingHit) -> str:
    """Plain inline SVG hub-and-spoke diagram for the ring drawer (no external libs/assets)."""
    import math

    cx, cy, radius = 130, 95, 62
    n = max(1, len(hit.members))
    parts = [
        '<svg viewBox="0 0 260 190" width="260" height="190" role="img" '
        f'aria-label="Ring graph for {hit.key} with {hit.accounts} accounts">',
    ]
    for i, member in enumerate(hit.members[:10]):
        angle = (2 * math.pi * i / min(n, 10)) - math.pi / 2
        mx = round(cx + radius * math.cos(angle), 1)
        my = round(cy + radius * math.sin(angle), 1)
        parts.append(f'<line x1="{cx}" y1="{cy}" x2="{mx}" y2="{my}" stroke="#64748b" stroke-width="1.5"/>')
        parts.append(f'<circle cx="{mx}" cy="{my}" r="11" fill="#0f766e"/>')
        short = member[-4:]
        parts.append(f'<text x="{mx}" y="{my + 3}" text-anchor="middle" font-size="7" fill="#ffffff">{short}</text>')
    parts.append(f'<circle cx="{cx}" cy="{cy}" r="18" fill="#b91c1c"/>')
    hub_label = hit.key[:10]
    parts.append(f'<text x="{cx}" y="{cy + 3}" text-anchor="middle" font-size="7" fill="#ffffff">{hub_label}</text>')
    parts.append("</svg>")
    return "".join(parts)
