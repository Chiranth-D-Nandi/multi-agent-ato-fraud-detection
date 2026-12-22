"""P1: Scalability smoke benchmark (ingest, adjudicate window, 1,000 memory_search calls).

All traffic is 100% synthetic (reserved RFC 1918 / 5737 IPs, zero real PII).
Outputs out/perf/load_smoke.json.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate, load_jsonl
from watchtower.harness.report import HONESTY_BANNER
from watchtower.pipeline import run


def _make_synthetic_batch(n_events: int, seed: int = 7) -> list[dict[str, Any]]:
    rng = random.Random(seed + 50000)
    t0 = datetime(2026, 11, 7, 0, 0, 0, tzinfo=UTC)
    etypes = [
        ("login_success", "login"),
        ("login_fail", "login"),
        ("new_device", "device"),
        ("geo_change", "device"),
        ("support_contact", "support"),
        ("small_txn", "transaction"),
        ("txn_attempt", "transaction"),
    ]
    geos = ["NL-AMS", "US-NYC", "GB-LON", "IN-BLR", "DE-BER", "SG-SIN"]
    rows: list[dict[str, Any]] = []
    for i in range(1, n_events + 1):
        et, ch = etypes[i % len(etypes)]
        aid = f"acct_{(i % 500) + 1:04d}"
        did = f"dev_{(i % 800) + 1:04d}"
        ts = (t0 + timedelta(seconds=i * 2)).isoformat().replace("+00:00", "Z")
        rows.append(
            {
                "event_id": f"evt_{seed}_{i:05d}",
                "seed": seed,
                "seq": i,
                "ts": ts,
                "account_id": aid,
                "event_type": et,
                "channel": ch,
                "ip": f"10.10.{(i // 250) % 250}.{(i % 250) + 1}",
                "device_id": did,
                "geo": geos[i % len(geos)],
                "amount_usd": round(rng.uniform(5.0, 200.0), 2) if ch == "transaction" else None,
                "payload_text": f"load smoke {et} for user_{aid[-4:]}",
                "is_planted_ato": False,
                "planted_group": None,
                "benign_group": None,
            }
        )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ATO Watchtower scalability smoke benchmark")
    parser.add_argument("--events", type=int, default=50000)
    parser.add_argument("--adjudicate-window", type=int, default=2000)
    parser.add_argument("--searches", type=int, default=1000)
    parser.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    parser.add_argument("--out", type=str, default="out/perf/load_smoke.json")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="wt_load_") as tmp_s:
        tmp = Path(tmp_s)
        events = _make_synthetic_batch(args.events)

        # Phase 1: Ingest throughput (insert + index build)
        db_path = tmp / "load.db"
        db = Database(
            load_settings(
                {
                    "db_backend": "postgres" if (args.backend == "postgres" and os.getenv("DATABASE_URL")) else "sqlite",
                    "sqlite_db_path": db_path,
                }
            )
        )
        db.init_schema()
        t0 = time.perf_counter()
        db.insert_events(events)
        ingest_s = max(1e-6, time.perf_counter() - t0)
        ingest_eps = round(args.events / ingest_s, 1)
        db.close()

        # Phase 2: Adjudicate contiguous window (full Arm C pipeline)
        meta7 = generate(7, tmp / "gen7")
        ev7 = load_jsonl(meta7.events_path)[: args.adjudicate_window]
        win_path = tmp / "adj_window.jsonl"
        win_path.write_text("\n".join(json.dumps(r) for r in ev7) + "\n", encoding="utf-8")
        db_adj = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
        db_adj.init_schema()
        t1 = time.perf_counter()
        run("C", 7, win_path, db=db_adj, work_dir=tmp / "adj_meko", emit_artifacts=False)
        adj_s = max(1e-6, time.perf_counter() - t1)
        adj_dps = round(len(ev7) / adj_s, 1)
        db_adj.close()

        # Phase 3: Memory search latency (warm cache, >=1000 calls)
        adapter = LocalMekoAdapter(tmp / "search_meko")
        dp = adapter.datapack_create("signals")
        for i in range(200):
            adapter.memory_add(
                dp,
                f"LOGIN_ANOMALY: acct_{(i % 50) + 1:04d} failed login burst in 10m [evt:evt_7_{i + 1:05d}]",
                kind="LOGIN_ANOMALY",
                tags=["login", f"acct_{(i % 50) + 1:04d}"],
                evidence=[f"evt_7_{i + 1:05d}"],
            )
        # Warm cache
        adapter.memory_search(dp, "acct_0001 failed login", top_k=5)
        lat_ms: list[float] = []
        for i in range(args.searches):
            q = f"acct_{(i % 50) + 1:04d} failed login"
            ts = time.perf_counter()
            adapter.memory_search(dp, q, top_k=5)
            lat_ms.append((time.perf_counter() - ts) * 1000.0)
        adapter.close()

    lat_ms.sort()
    avg_ms = round(statistics.mean(lat_ms), 3)
    p95_ms = round(lat_ms[int(0.95 * (len(lat_ms) - 1))], 3)

    result = {
        "honesty_banner": HONESTY_BANNER,
        "ran_at": datetime.now(UTC).isoformat(),
        "n_events": args.events,
        "adjudicate_window_events": len(ev7),
        "partial": len(ev7) < args.events,
        "environment": {
            "backend": args.backend,
            "python_version": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "ingest": {
            "events": args.events,
            "elapsed_s": round(ingest_s, 3),
            "events_per_sec": ingest_eps,
        },
        "adjudicate": {
            "decisions": len(ev7),
            "elapsed_s": round(adj_s, 3),
            "decisions_per_sec": adj_dps,
            "note": "Contiguous window of full Arm C pipeline (not extrapolated to 50k).",
        },
        "memory_search": {
            "calls": args.searches,
            "indexed_memories": 200,
            "warm_cache": True,
            "avg_ms": avg_ms,
            "p95_ms": p95_ms,
        },
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
