"""P3: Compute token & relevance efficiency metrics from committed artifacts.

Uses deterministic `ceil(chars / 4)` heuristic explicitly labeled ESTIMATE.
Outputs out/perf/token_metrics.json.
"""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path

from watchtower.config import REPO_ROOT
from watchtower.generator.events import generate, load_jsonl
from watchtower.harness.report import HONESTY_BANNER


def est_tokens(text: str) -> int:
    return math.ceil(len(text) / 4) if text else 0


def main() -> int:
    # 1. Raw event text vs stored signal/pattern text (seed 7)
    meta = generate(7, REPO_ROOT / "data")
    events = load_jsonl(meta.events_path)
    raw_event_chars = sum(len(json.dumps(e, separators=(",", ":"))) for e in events)
    raw_event_tokens_est = est_tokens("".join(json.dumps(e, separators=(",", ":")) for e in events))

    sess_sum = json.loads((REPO_ROOT / "out" / "sessions" / "summary_sessions.json").read_text(encoding="utf-8"))
    totals = sess_sum["totals"]

    le_path = REPO_ROOT / "out" / "sessions" / "learning_events.jsonl"
    le_rows = [json.loads(ln) for ln in le_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    approved = [r for r in le_rows if r.get("type") == "candidate_approve"]
    stored_pat_chars = sum(len(json.dumps(r, separators=(",", ":"))) for r in approved)
    stored_pat_tokens_est = est_tokens("".join(json.dumps(r, separators=(",", ":")) for r in approved))

    r4_path = REPO_ROOT / "out" / "sessions" / "ablation_postgres_only.json"
    r4 = json.loads(r4_path.read_text(encoding="utf-8")) if r4_path.exists() else {}

    sl_path = REPO_ROOT / "out" / "selflearning" / "smoke.json"
    sl = json.loads(sl_path.read_text(encoding="utf-8")) if sl_path.exists() else {}

    # Approximate per-seed stored vs raw compression ratio
    n_seeds = max(1, int(sess_sum.get("n_seeds", 1)))
    avg_pat_chars_per_seed = stored_pat_chars / n_seeds
    compression_ratio = round(raw_event_chars / max(1.0, avg_pat_chars_per_seed), 1)

    out = {
        "honesty_banner": HONESTY_BANNER,
        "generated_at": datetime.now(UTC).isoformat(),
        "token_method": "ESTIMATE: ceil(chars / 4) heuristic (no external tokenizer; LLM_MODE=off)",
        "memory_write_efficiency": {
            "seed_7_raw_events": len(events),
            "seed_7_raw_chars": raw_event_chars,
            "seed_7_raw_tokens_est": raw_event_tokens_est,
            "approved_patterns_total_50_seeds": len(approved),
            "approved_patterns_chars_total": stored_pat_chars,
            "approved_patterns_tokens_est_total": stored_pat_tokens_est,
            "avg_pattern_chars_per_seed": round(avg_pat_chars_per_seed, 1),
            "raw_to_pattern_compression_ratio": compression_ratio,
        },
        "reuse_vs_shortfall": {
            "n_seeds": n_seeds,
            "patterns_promoted_arm_c": int(totals["patterns_promoted_arm_c"]),
            "reuse_citations_arm_c": int(totals["reuse_citations_arm_c"]),
            "rediscoveries_arm_c": int(totals["rediscoveries_arm_c"]),
            "drift_alerts_arm_c": int(totals["drift_alerts_arm_c"]),
            "staleness_alerts_arm_c": int(totals["staleness_alerts_arm_c"]),
            "r4_memory_off_shortfalls_mean": r4.get("memory_off_sql_only", {}).get("memory_shortfall_decisions_mean"),
        },
        "selflearning_smoke": {
            "status": sl.get("status", "unavailable"),
            "calls_recorded": len(sl.get("calls", [])),
            "real_cloud_mcp_connected": bool(sl.get("observations", {}).get("real_cloud_mcp_connected")),
        },
    }
    out_path = REPO_ROOT / "out" / "perf" / "token_metrics.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
