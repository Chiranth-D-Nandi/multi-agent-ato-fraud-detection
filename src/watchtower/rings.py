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
