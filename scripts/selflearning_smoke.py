"""Cloud-only smoke test for Meko self-learning tools (Phase 3 Feature A).

Exits with code 3 (`{"status":"skipped","reason":"no cloud credentials"}`) when
MEKO_MODE != 'cloud' or MEKO_API_KEY is unset. Never fakes cloud outcomes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from watchtower.adapters import get_adapter
from watchtower.config import load_settings
from watchtower.generator.events import generate, load_jsonl

PACE_SECONDS = 6.5  # Respect ~10 calls/min per datapack per user


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Meko Cloud self-learning smoke script")
    parser.add_argument("--out", type=str, default="out/selflearning/smoke.json")
    args = parser.parse_args(argv)

    mode = os.getenv("MEKO_MODE", "local").strip().lower()
    api_key = os.getenv("MEKO_API_KEY", "").strip()
    if mode != "cloud" or not api_key:
        print(json.dumps({"status": "skipped", "reason": "no cloud credentials"}))
        return 3

    settings = load_settings()
    adapter = get_adapter(settings)
    meta = generate(7, "data")
    events = load_jsonl(meta.events_path)
    e0, e1 = events[0]["event_id"], events[1]["event_id"]

    calls: list[dict[str, object]] = []

    def timed(op: str, fn):
        t0 = time.perf_counter()
        try:
            res = fn()
            calls.append({"op": op, "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "ok": True})
            return res
        except Exception as exc:
            calls.append({"op": op, "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "ok": False, "error": str(exc)})
            return None

    dp = settings.meko_datapack_signals_id or timed("datapack_create", lambda: adapter.datapack_create("selflearning_smoke"))
    if not dp:
        print(json.dumps({"status": "error", "reason": "datapack_create failed"}))
        return 1

    # 3 sample memories (signal, pattern with BPV header, playbook line)
    for label, text, kind in (
        ("signal", f"LOGIN_ANOMALY: acct_0001 failed login burst [evt:{e0}]", "LOGIN_ANOMALY"),
        ("pattern", f"[P:pat_7_smoke] [valid_from=2026-11-07T00:00:00Z] [valid_to=open] [superseded_by=none] SUPPORT_RISK reset payout chain [evt:{e1}]", "PATTERN"),
        ("playbook", "Block payout attempts when 3+ distinct channels corroborate takeover.", "PLAYBOOK"),
    ):
        timed(f"memory_add_{label}", lambda t=text, k=kind: adapter.memory_add(dp, t, kind=k, tags=["smoke", label], evidence=[e0]))
        time.sleep(PACE_SECONDS)

    prompts = [
        "Why was the fast-burn ATO payout blocked?",
        "Why was the poisoned memory write refused?",
        "Which pattern was live after supersession?",
    ]
    search_hits = []
    for p in prompts:
        hits = timed("memory_search", lambda q=p: adapter.memory_search(dp, q, top_k=5)) or []
        search_hits.append({"prompt": p, "hit_count": len(hits), "texts": [h.text[:120] for h in hits]})
        time.sleep(PACE_SECONDS)

    status = timed("selflearning_status", lambda: adapter.selflearning_status(dp))
    timed("selflearning_query_log", lambda: adapter.selflearning_query_log(dp, limit=20))
    shortfalls = timed("selflearning_shortfalls", lambda: adapter.selflearning_shortfalls(dp)) or []
    verify_res = timed("selflearning_verify", lambda: adapter.selflearning_verify(dp, prompt=prompts[0])) or {}

    promoted_seen = any("pat_7_smoke" in txt for item in search_hits for txt in item["texts"])
    out = {
        "status": "ok",
        "ran_at": datetime.now(UTC).isoformat(),
        "calls": calls,
        "context_search_hits": search_hits,
        "shortfalls": shortfalls,
        "verify": {"prompt": prompts[0], "outcome": verify_res},
        "selflearning_status": status,
        "observations": {"context_search_returns_promoted": promoted_seen},
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"status": "ok", "out": str(out_path)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
