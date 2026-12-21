"""3-arm benchmark harness with bootstrap 95% CIs (Section 4.2)."""

from __future__ import annotations

import argparse
import csv
import json
import random
import shutil
import statistics
import tempfile
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT, load_prices_json, load_settings
from watchtower.db import Database
from watchtower.generator.events import generate
from watchtower.pipeline import run

SEEDS_FULL: list[int] = [7, 42, 1337] + list(range(101, 148))  # 50 seeds
SEEDS_QUICK: list[int] = [7, 42, 1337] + list(range(101, 108))  # 10 seeds

RESULT_COLUMNS: list[str] = [
    "seed",
    "arm",
    "events",
    "planted_atos",
    "stopped_before_payout",
    "dollar_protected",
    "false_alerts",
    "false_blocks",
    "lead_steps_median",
    "lead_steps_mean",
    "tokens_in",
    "tokens_out",
    "cache_read_tokens",
    "cost_usd",
    "latency_p50_ms",
    "latency_p95_ms",
    "trace_coverage_pct",
    "gate_allows",
    "gate_denies",
    "restores",
    "patterns_promoted",
    "patterns_superseded",
    "poison_accepted",
]

CI_METRICS = [
    "stopped_before_payout",
    "dollar_protected",
    "false_alerts",
    "false_blocks",
    "lead_steps_median",
    "trace_coverage_pct",
]

HONESTY_BANNER = (
    "SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, "
    "not calibrated probabilities on real traffic."
)


def bootstrap_ci(values: list[float], *, resamples: int = 10000, seed: int = 20261222) -> tuple[float, float]:
    if not values:
        return (0.0, 0.0)
    if len(values) == 1:
        v = round(float(values[0]), 4)
        return (v, v)
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(resamples):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(0.025 * (resamples - 1))]
    hi = means[int(0.975 * (resamples - 1))]
    return (round(lo, 4), round(hi, 4))


def _cost_status() -> str:
    prices = load_prices_json()
    if all(
        prices.get(k) is None
        for k in ("rate_in_per_1m_tokens", "rate_out_per_1m_tokens", "rate_cache_read_per_1m_tokens")
    ):
        return "n/a (no rates configured)"
    return "configured"


def run_benchmark(
    *,
    seeds_mode: str = "quick",
    arms: list[str] | None = None,
    out_dir: Path | str = "out",
    data_dir: Path | str = "data",
    emit_docs: bool = True,
) -> dict[str, Any]:
    seeds = SEEDS_FULL if seeds_mode == "full" else SEEDS_QUICK
    arm_list = arms or ["A", "B", "C"]
    out_path = Path(out_dir)
    raw_dir = out_path / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    data_path = Path(data_dir)
    data_path.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    decision_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="wt_bench_") as tmp_s:
        tmp = Path(tmp_s)
        for seed in seeds:
            meta = generate(seed, data_path)
            for arm in arm_list:
                db = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": ":memory:"}))
                db.init_schema()
                res = run(
                    arm,
                    seed,
                    meta.events_path,
                    db=db,
                    work_dir=tmp / f"meko_{arm}_{seed}",
                    emit_artifacts=False,
                )
                db.close()
                m = res.metrics
                rows.append({col: m.get(col) for col in RESULT_COLUMNS})
                for d in res.decisions:
                    if d["action"] != "allow" or d["group"]:
                        decision_rows.append(
                            {
                                "seed": seed,
                                "arm": arm,
                                "decision_id": d["decision_id"],
                                "seq": d["seq"],
                                "action": d["action"],
                                "group": d["group"],
                                "lead_steps": d["lead_steps"],
                                "trace_id": d["trace_id"],
                            }
                        )

    results_csv = raw_dir / "results.csv"
    with results_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=RESULT_COLUMNS)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

    decisions_csv = raw_dir / "decisions.csv"
    with decisions_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["seed", "arm", "decision_id", "seq", "action", "group", "lead_steps", "trace_id"],
        )
        writer.writeheader()
        for d in decision_rows:
            writer.writerow(d)

    per_arm: dict[str, Any] = {}
    for arm in arm_list:
        arm_rows = [r for r in rows if r["arm"] == arm]
        metrics_agg: dict[str, Any] = {}
        for metric in CI_METRICS:
            vals = [float(r[metric] or 0.0) for r in arm_rows]
            mean_v = round(float(statistics.mean(vals)), 4) if vals else 0.0
            std_v = round(float(statistics.pstdev(vals)), 4) if len(vals) > 1 else 0.0
            ci_lo, ci_hi = bootstrap_ci(vals, resamples=10000, seed=20261222)
            metrics_agg[metric] = {
                "mean": mean_v,
                "std": std_v,
                "ci_low": ci_lo,
                "ci_high": ci_hi,
            }
        metrics_agg["cost_usd"] = _cost_status()
        metrics_agg["tokens_in_mean"] = round(
            float(statistics.mean([float(r["tokens_in"] or 0) for r in arm_rows])), 2
        )
        metrics_agg["tokens_out_mean"] = round(
            float(statistics.mean([float(r["tokens_out"] or 0) for r in arm_rows])), 2
        )
        per_arm[arm] = {
            "n_seeds": len(arm_rows),
            "metrics": metrics_agg,
        }

    summary = {
        "honesty_banner": HONESTY_BANNER,
        "seeds_mode": seeds_mode,
        "n_seeds": len(seeds),
        "seeds": seeds,
        "arms": arm_list,
        "bootstrap_resamples": 10000,
        "bootstrap_seed": 20261222,
        "cost_status": _cost_status(),
        "per_arm": per_arm,
    }
    summary_json = out_path / "summary.json"
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = render_summary_md(summary)
    summary_md = out_path / "summary.md"
    summary_md.write_text(md, encoding="utf-8")

    if emit_docs:
        docs_metrics = REPO_ROOT / "docs" / "METRICS.md"
        docs_metrics.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(summary_md, docs_metrics)

    return summary


def render_summary_md(summary: dict[str, Any]) -> str:
    lines = [
        "# ATO Watchtower — Benchmark Metrics",
        "",
        f"> {HONESTY_BANNER}",
        "",
        f"- **Mode:** `{summary['seeds_mode']}` ({summary['n_seeds']} seeds × {len(summary['arms'])} arms)",
        f"- **Bootstrap CIs:** {summary['bootstrap_resamples']} resamples (`random.Random({summary['bootstrap_seed']})`)",
        f"- **LLM tokens:** `0 (LLM off)` · **Cost:** `{summary['cost_status']}`",
        "",
        "| Metric | Arm A (Stateless) | Arm B (Vector-only) | Arm C (Full Watchtower, 95% CI) |",
        "|---|---|---|---|",
    ]
    pa = summary["per_arm"]

    def fmt(arm: str, metric: str, with_ci: bool = False) -> str:
        if arm not in pa:
            return "n/a"
        m = pa[arm]["metrics"][metric]
        if with_ci:
            return f"{m['mean']:.2f} [{m['ci_low']:.2f}, {m['ci_high']:.2f}]"
        return f"{m['mean']:.2f}"

    labels = [
        ("stopped_before_payout", "stopped_before_payout (of 12)"),
        ("dollar_protected", "dollar_protected ($)"),
        ("false_alerts", "false_alerts"),
        ("false_blocks", "false_blocks"),
        ("lead_steps_median", "lead_steps_median"),
        ("trace_coverage_pct", "trace_coverage_pct (%)"),
    ]
    for key, label in labels:
        lines.append(f"| {label} | {fmt('A', key)} | {fmt('B', key)} | {fmt('C', key, with_ci=True)} |")
    lines.append(f"| cost_usd | {summary['cost_status']} | {summary['cost_status']} | {summary['cost_status']} |")
    lines.append("")
    lines.append("Raw data: `out/raw/results.csv`, `out/raw/decisions.csv`, `out/summary.json`.")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run 3-arm ATO Watchtower benchmark harness")
    parser.add_argument("--seeds", choices=["full", "quick"], default="quick")
    parser.add_argument("--quick", action="store_true", help="Alias for --seeds quick")
    parser.add_argument("--arms", type=str, default="A,B,C")
    parser.add_argument("--out", type=str, default="out")
    args = parser.parse_args(argv)
    mode = "quick" if args.quick else args.seeds
    arm_list = [a.strip().upper() for a in args.arms.split(",") if a.strip()]
    summary = run_benchmark(seeds_mode=mode, arms=arm_list, out_dir=args.out)
    print(json.dumps({"seeds_mode": summary["seeds_mode"], "n_seeds": summary["n_seeds"], "arms": arm_list}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
