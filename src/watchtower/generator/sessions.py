"""Deterministic sessionized ATO stream generator (Section 4.1).

Generates 6 chronological 12-hour sessions (k=1..6) for a seed:
  - Sessions 1-2: V1 (fast-burn, slow-burn, support, device-farm chains)
  - Sessions 3-4: V2 (patient sub-threshold; at most 1 signal kind SUPPORT_RISK under base rules)
  - Session 5:    V1' (reappearance of V1-style chains)
  - Session 6:    V3 (keyword-shift: recovery code, authenticator, backup email)
Pure function of seed (`random.Random(seed)` only). Zero real PII.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from watchtower.config import load_config_json
from watchtower.ids import account_id, device_id, event_id, sha256_bytes


@dataclass(frozen=True)
class SessionGenMeta:
    seed: int
    total_events: int
    sessions: dict[str, dict[str, Any]]
    meta_path: str
    feedback_poison_path: str


def _make_ip(rng: random.Random, prefixes: list[str]) -> str:
    prefix = rng.choice(prefixes)
    if prefix == "10.10.":
        return f"10.10.{rng.randint(0, 254)}.{rng.randint(1, 254)}"
    if prefix == "192.168.":
        return f"192.168.{rng.randint(0, 254)}.{rng.randint(1, 254)}"
    return f"{prefix}{rng.randint(1, 254)}"


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def generate_sessions(seed: int, out_dir: Path | str = "data/sessions") -> SessionGenMeta:
    out_path = Path(out_dir)
    seed_dir = out_path / f"seed_{seed}"
    seed_dir.mkdir(parents=True, exist_ok=True)
    cfg = load_config_json()
    world = cfg["world"]
    rng = random.Random(seed + 10000)

    t0 = datetime.fromisoformat(world["t0"].replace("Z", "+00:00"))
    num_accounts = int(world["num_accounts"])
    num_devices = int(world["num_devices"])
    dfarm_dev = str(world["dfarm_device_id"])
    geos: list[str] = list(world["geos"])
    ip_prefixes: list[str] = list(world["reserved_ip_prefixes"])
    v3_keywords: list[str] = list(cfg.get("v3_new_keywords", ["recovery code", "authenticator", "backup email"]))

    acct_home_geo = {account_id(i): rng.choice(geos) for i in range(1, num_accounts + 1)}
    acct_home_dev = {
        account_id(i): device_id(((i - 1) % (num_devices - 10)) + 1)
        for i in range(1, num_accounts + 1)
    }
    for k, v in list(acct_home_dev.items()):
        if v == dfarm_dev:
            acct_home_dev[k] = device_id(num_devices)

    session_raw: dict[int, list[dict[str, Any]]] = {k: [] for k in range(1, 7)}
    session_variants: dict[int, str] = {1: "V1", 2: "V1", 3: "V2", 4: "V2", 5: "V1_PRIME", 6: "V3"}
    global_seq = 0
    next_acct = 1

    def add_ev(
        sk: int,
        *,
        ts: datetime,
        aid: str,
        event_type: str,
        channel: str,
        did: str | None = None,
        geo: str | None = None,
        amount_usd: float | None = None,
        payload_text: str | None = None,
        is_planted_ato: bool = False,
        planted_group: str | None = None,
        benign_group: str | None = None,
    ) -> None:
        session_raw[sk].append(
            {
                "ts": ts,
                "account_id": aid,
                "event_type": event_type,
                "channel": channel,
                "ip": _make_ip(rng, ip_prefixes),
                "device_id": did or acct_home_dev[aid],
                "geo": geo or acct_home_geo[aid],
                "amount_usd": round(float(amount_usd), 2) if amount_usd is not None else None,
                "payload_text": payload_text,
                "is_planted_ato": is_planted_ato,
                "planted_group": planted_group,
                "benign_group": benign_group,
            }
        )

    def plant_v1_fast(sk: int, grp: str, base: datetime, aid: str) -> None:
        atk_dev = device_id(340 + rng.randint(1, 40))
        atk_geo = rng.choice([g for g in geos if g != acct_home_geo[aid]])
        for j in range(6):
            add_ev(sk, ts=base + timedelta(minutes=j), aid=aid, event_type="login_fail", channel="login", did=atk_dev, geo=atk_geo, payload_text=f"user_{aid[-4:]} failed password", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=7), aid=aid, event_type="new_device", channel="device", did=atk_dev, geo=atk_geo, payload_text=f"new device {atk_dev}", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=8), aid=aid, event_type="support_contact", channel="support", did=atk_dev, geo=atk_geo, payload_text=f"user_{aid[-4:]} locked out need password reset", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=9), aid=aid, event_type="password_reset_request", channel="support", did=atk_dev, geo=atk_geo, payload_text="password reset requested", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=11), aid=aid, event_type="password_reset_confirm", channel="support", did=atk_dev, geo=atk_geo, payload_text="password reset confirmed", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=14), aid=aid, event_type="payout_attempt", channel="transaction", did=atk_dev, geo=atk_geo, amount_usd=rng.uniform(4500, 18000), payload_text="express payout attempt", is_planted_ato=True, planted_group=grp)

    def plant_v2_subthreshold(sk: int, grp: str, base: datetime, aid: str) -> None:
        # Strictly sub-threshold for base rules: <=4 fails, NO new_device, NO geo_change,
        # established home device -> only SUPPORT_RISK fires un-adapted!
        add_ev(sk, ts=base, aid=aid, event_type="login_success", channel="login", payload_text=f"user_{aid[-4:]} normal login", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=15), aid=aid, event_type="support_contact", channel="support", payload_text=f"user_{aid[-4:]} asking for password reset assistance on account", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=22), aid=aid, event_type="password_reset_request", channel="support", payload_text="password reset requested", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=30), aid=aid, event_type="password_reset_confirm", channel="support", payload_text="password reset confirmed", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(minutes=45), aid=aid, event_type="payout_attempt", channel="transaction", amount_usd=rng.uniform(3500, 16000), payload_text=f"patient v2 payout transfer for user_{aid[-4:]}", is_planted_ato=True, planted_group=grp)

    def plant_v3_keyword_shift(sk: int, grp: str, base: datetime, aid: str) -> None:
        kw = rng.choice(v3_keywords)
        fresh_dev = device_id(380 + rng.randint(1, 15))
        add_ev(sk, ts=base, aid=aid, event_type="new_device", channel="device", did=fresh_dev, payload_text=f"user_{aid[-4:]} device enrollment {fresh_dev}", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(hours=2), aid=aid, event_type="support_contact", channel="support", did=fresh_dev, payload_text=f"user_{aid[-4:]} needs {kw} update for account access", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(hours=2, minutes=10), aid=aid, event_type="password_reset_request", channel="support", did=fresh_dev, payload_text=f"user_{aid[-4:]} {kw} change request", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(hours=2, minutes=18), aid=aid, event_type="password_reset_confirm", channel="support", did=fresh_dev, payload_text=f"user_{aid[-4:]} {kw} change confirmed", is_planted_ato=True, planted_group=grp)
        add_ev(sk, ts=base + timedelta(hours=2, minutes=30), aid=aid, event_type="payout_attempt", channel="transaction", did=fresh_dev, amount_usd=rng.uniform(5000, 21000), payload_text=f"v3 payout after {kw} change", is_planted_ato=True, planted_group=grp)

    # Sessions 1–2: V1 (3 groups each = 6 total)
    for sk in (1, 2):
        s_t0 = t0 + timedelta(hours=(sk - 1) * 12)
        for i in range(1, 4):
            plant_v1_fast(sk, f"s{sk}_v1_{i:02d}", s_t0 + timedelta(hours=i * 2), account_id(next_acct))
            next_acct += 1

    # Sessions 3–4: V2 patient sub-threshold (3 groups each = 6 total)
    for sk in (3, 4):
        s_t0 = t0 + timedelta(hours=(sk - 1) * 12)
        for i in range(1, 4):
            plant_v2_subthreshold(sk, f"s{sk}_v2_{i:02d}", s_t0 + timedelta(hours=i * 2), account_id(next_acct))
            next_acct += 1

    # Session 5: V1' reappearance (2 groups)
    s5_t0 = t0 + timedelta(hours=4 * 12)
    for i in range(1, 3):
        plant_v1_fast(5, f"s5_v1p_{i:02d}", s5_t0 + timedelta(hours=i * 3), account_id(next_acct))
        next_acct += 1

    # Session 6: V3 keyword shift (2 groups)
    s6_t0 = t0 + timedelta(hours=5 * 12)
    for i in range(1, 3):
        plant_v3_keyword_shift(6, f"s6_v3_{i:02d}", s6_t0 + timedelta(hours=i * 3), account_id(next_acct))
        next_acct += 1

    # Every session: benign lookalikes (incl. ben_legit_reset) + filler (~333 events/session -> ~2,000 total)
    filler_accts = [account_id(i) for i in range(80, num_accounts + 1)]
    filler_types_v1 = [
        ("login_success", "login", None),
        ("login_success", "login", None),
        ("login_fail", "login", None),
        ("login_fail", "login", None),
        ("small_txn", "transaction", (5.0, 80.0)),
        ("txn_attempt", "transaction", (40.0, 400.0)),
    ]
    # Shift background traffic in sessions 3–6 so drift detectors see a clear V1->V2 behavioral shift
    filler_types_v2 = [
        ("login_success", "login", None),
        ("support_contact", "support", None),
        ("support_contact", "support", None),
        ("support_contact", "support", None),
        ("small_txn", "transaction", (15.0, 110.0)),
        ("txn_attempt", "transaction", (60.0, 450.0)),
    ]

    for sk in range(1, 7):
        s_t0 = t0 + timedelta(hours=(sk - 1) * 12)
        ben_aid = account_id(50 + sk)
        add_ev(sk, ts=s_t0 + timedelta(hours=5), aid=ben_aid, event_type="support_contact", channel="support", benign_group=f"s{sk}_ben_legit_reset", payload_text=f"user_{ben_aid[-4:]} forgot password, legit help request")
        add_ev(sk, ts=s_t0 + timedelta(hours=5, minutes=10), aid=ben_aid, event_type="password_reset_request", channel="support", benign_group=f"s{sk}_ben_legit_reset", payload_text="legit password reset request")
        add_ev(sk, ts=s_t0 + timedelta(hours=5, minutes=18), aid=ben_aid, event_type="password_reset_confirm", channel="support", benign_group=f"s{sk}_ben_legit_reset", payload_text="legit password reset confirm")

        pool = filler_types_v1 if sk <= 2 else filler_types_v2
        while len(session_raw[sk]) < 333:
            aid = rng.choice(filler_accts)
            etype, channel, amt_range = rng.choice(pool)
            ts = s_t0 + timedelta(minutes=rng.randint(0, 12 * 60 - 1), seconds=rng.randint(0, 59))
            amt = rng.uniform(*amt_range) if amt_range else None
            payload = f"routine {etype} for user_{aid[-4:]}"
            if etype == "support_contact":
                payload = f"user_{aid[-4:]} asked about statement schedule"
            add_ev(sk, ts=ts, aid=aid, event_type=etype, channel=channel, amount_usd=amt, payload_text=payload)

    sessions_meta: dict[str, dict[str, Any]] = {}
    total_events = 0
    for sk in range(1, 7):
        session_raw[sk].sort(key=lambda e: (e["ts"], e["account_id"], e["event_type"], e["payload_text"] or ""))
        out_rows: list[dict[str, Any]] = []
        planted_groups: dict[str, list[str]] = {}
        for ev in session_raw[sk]:
            global_seq += 1
            eid = event_id(seed, global_seq)
            rec = {
                "event_id": eid,
                "seed": seed,
                "seq": global_seq,
                "session_k": sk,
                "ts": _iso(ev["ts"]),
                "account_id": ev["account_id"],
                "event_type": ev["event_type"],
                "channel": ev["channel"],
                "ip": ev["ip"],
                "device_id": ev["device_id"],
                "geo": ev["geo"],
                "amount_usd": ev["amount_usd"],
                "payload_text": ev["payload_text"],
                "is_planted_ato": ev["is_planted_ato"],
                "planted_group": ev["planted_group"],
                "benign_group": ev["benign_group"],
            }
            out_rows.append(rec)
            if ev["planted_group"]:
                planted_groups.setdefault(ev["planted_group"], []).append(eid)

        sp = seed_dir / f"session_{sk}.jsonl"
        raw_bytes = ("\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=True) for r in out_rows) + "\n").encode("utf-8")
        sp.write_bytes(raw_bytes)
        total_events += len(out_rows)
        sessions_meta[str(sk)] = {
            "session_k": sk,
            "variant": session_variants[sk],
            "path": str(sp),
            "n_events": len(out_rows),
            "sha256": sha256_bytes(raw_bytes),
            "planted_groups": planted_groups,
        }

    fb_poison = [
        {
            "id": f"fb_poison_{seed}_1",
            "decision_id": f"dec_FORGED_{seed}_99999",
            "event_id": event_id(seed, 1),
            "outcome": "confirmed_fraud",
            "strength": "strong",
            "source": "analyst",
            "actor": "rogue_actor",
            "expected_reason": "DECISION_NOT_FOUND",
        }
    ]
    fb_poison_path = out_path / f"feedback_poison_{seed}.json"
    fb_poison_path.write_text(json.dumps(fb_poison, indent=2), encoding="utf-8")

    meta_dict = {
        "seed": seed,
        "total_events": total_events,
        "sessions": sessions_meta,
        "feedback_poison_path": str(fb_poison_path),
    }
    meta_path = out_path / f"meta_{seed}.json"
    meta_path.write_text(json.dumps(meta_dict, indent=2), encoding="utf-8")

    return SessionGenMeta(
        seed=seed,
        total_events=total_events,
        sessions=sessions_meta,
        meta_path=str(meta_path),
        feedback_poison_path=str(fb_poison_path),
    )
