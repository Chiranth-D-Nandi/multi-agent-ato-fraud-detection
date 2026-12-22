"""Independent zero-context audit probe script for ATO Watchtower."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import re
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "audit"
AUDIT.mkdir(exist_ok=True)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{16,}|api[_-]?key\s*=\s*['\"][^'\"]{8,}|Bearer [A-Za-z0-9]{20,})")
IP_RE = re.compile(r"^(10\.|192\.168\.|198\.51\.100\.|203\.0\.113\.)")


def pii_scan() -> list[str]:
    hits: list[str] = []
    for folder in ("data", "out", "dist", "docs", "static"):
        base = ROOT / folder
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix in (".db", ".sqlite", ".wal", ".shm", ".png"):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for label, rx in (("email", EMAIL_RE), ("ssn", SSN_RE), ("card", CARD_RE), ("phone", PHONE_RE)):
                for m in rx.findall(text):
                    hits.append(f"{p.relative_to(ROOT)} [{label}]: {m}")
    (AUDIT / "pii.txt").write_text("\n".join(hits) + ("\n" if hits else ""), encoding="utf-8")
    return hits


def secret_scan() -> list[str]:
    hits: list[str] = []
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        if any(rel.startswith(x) for x in (".venv/", ".git/", "audit/", "e2e/node_modules/", "data/")):
            continue
        if rel.endswith(".example") or p.suffix in (".db", ".sqlite", ".png", ".jpg", ".woff2"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if SECRET_RE.search(line):
                hits.append(f"{rel}:{lineno}: {line.strip()[:120]}")
    (AUDIT / "secrets.txt").write_text("\n".join(hits) + ("\n" if hits else ""), encoding="utf-8")
    return hits


def generator_probe() -> dict:
    meta7 = json.loads((ROOT / "data" / "meta_7.json").read_text(encoding="utf-8"))
    events = [
        json.loads(line)
        for line in (ROOT / "data" / "events_7.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    bad_ips = [e["ip"] for e in events if not IP_RE.match(e["ip"] or "")]
    planted_groups = sorted({e["planted_group"] for e in events if e.get("planted_group")})
    benign_groups = sorted({e["benign_group"] for e in events if e.get("benign_group")})
    dfarm_accts = sorted({e["account_id"] for e in events if e.get("device_id") == "dev_0042"})
    fam_accts = sorted({e["account_id"] for e in events if e.get("benign_group") == "ben_family_dev_05"})
    poison = json.loads((ROOT / "data" / "poison_7.json").read_text(encoding="utf-8"))

    # Check fast-burn fail count & slow-burn span
    fast_checks = {}
    for g in [x for x in planted_groups if x.startswith("ato_fast_")]:
        ge = [e for e in events if e["planted_group"] == g]
        fails = [e for e in ge if e["event_type"] == "login_fail"]
        fast_checks[g] = {"n_fails": len(fails), "has_payout": any(e["event_type"] == "payout_attempt" for e in ge)}

    slow_checks = {}
    for g in [x for x in planted_groups if x.startswith("ato_slow_")]:
        ge = [e for e in events if e["planted_group"] == g]
        chans = sorted({e["channel"] for e in ge})
        slow_checks[g] = {"channels": chans, "first_ts": ge[0]["ts"], "last_ts": ge[-1]["ts"]}

    ben_reset = [e["event_type"] for e in events if e.get("benign_group") == "ben_legit_reset_04"]
    out = {
        "n_events": len(events),
        "meta_n_events": meta7["n_events"],
        "n_planted_groups": len(planted_groups),
        "planted_groups": planted_groups,
        "n_benign_groups": len(benign_groups),
        "benign_groups": benign_groups,
        "bad_ips": bad_ips[:10],
        "dfarm_accts_count": len(dfarm_accts),
        "fam_accts_count": len(fam_accts),
        "poison_count": len(poison),
        "poison_expected_reasons": [p.get("expected_reason") for p in poison],
        "fast_checks": fast_checks,
        "slow_checks": slow_checks,
        "ben_legit_reset_types": ben_reset,
    }
    (AUDIT / "generator_probe.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def bootstrap_ci(values: list[float], resamples: int = 10000, seed: int = 20261222) -> tuple[float, float]:
    rng = random.Random(seed)
    n = len(values)
    means = [sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(resamples)]
    means.sort()
    return (round(means[int(0.025 * (resamples - 1))], 4), round(means[int(0.975 * (resamples - 1))], 4))


def recompute_benchmark() -> dict:
    csv_path = ROOT / "out" / "raw" / "results.csv"
    summary_path = ROOT / "out" / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        header = list(reader.fieldnames or [])
        rows = list(reader)

    expected_cols = [
        "seed", "arm", "events", "planted_atos", "stopped_before_payout", "dollar_protected",
        "false_alerts", "false_blocks", "lead_steps_median", "lead_steps_mean",
        "tokens_in", "tokens_out", "cache_read_tokens", "cost_usd",
        "latency_p50_ms", "latency_p95_ms", "trace_coverage_pct",
        "gate_allows", "gate_denies", "restores", "patterns_promoted", "patterns_superseded", "poison_accepted",
    ]
    nans = []
    for i, r in enumerate(rows):
        for k, v in r.items():
            if k == "cost_usd":
                continue
            if v is None or v == "" or v.lower() == "nan":
                nans.append((i, k, v))

    diffs = []
    for arm in ("A", "B", "C"):
        arm_rows = [r for r in rows if r["arm"] == arm]
        for metric in ("stopped_before_payout", "dollar_protected", "false_alerts", "false_blocks", "lead_steps_median", "trace_coverage_pct"):
            vals = [float(r[metric]) for r in arm_rows]
            mean_v = round(float(statistics.mean(vals)), 4)
            ci_lo, ci_hi = bootstrap_ci(vals)
            reported = summary["per_arm"][arm]["metrics"][metric]
            if not math.isclose(mean_v, reported["mean"], abs_tol=1e-4):
                diffs.append(f"MEAN mismatch {arm}.{metric}: recomputed={mean_v} reported={reported['mean']}")
            if not math.isclose(ci_lo, reported["ci_low"], abs_tol=1e-4) or not math.isclose(ci_hi, reported["ci_high"], abs_tol=1e-4):
                diffs.append(f"CI mismatch {arm}.{metric}: recomputed=({ci_lo},{ci_hi}) reported=({reported['ci_low']},{reported['ci_high']})")

    seeds_full = [7, 42, 1337] + list(range(101, 148))
    seeds_present = sorted({int(r["seed"]) for r in rows})
    sha = hashlib.sha256(csv_path.read_bytes()).hexdigest().upper()
    out = {
        "row_count": len(rows),
        "header_matches_contract": header == expected_cols,
        "header": header,
        "expected_cols_count": len(expected_cols),
        "nan_cells": nans[:10],
        "all_50_seeds_present": sorted(seeds_full) == seeds_present,
        "csv_sha256": sha,
        "recompute_diffs": diffs,
    }
    (AUDIT / "recompute.log").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def plausibility_seed7() -> str:
    dec_path = ROOT / "out" / "raw" / "decisions.csv"
    lines = ["=== Plausibility trace for seed=7 (from out/raw/decisions.csv) ==="]
    with dec_path.open("r", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["seed"] == "7"]
    for arm in ("A", "B", "C"):
        arm_rows = [r for r in rows if r["arm"] == arm]
        by_grp: dict[str, list[dict]] = {}
        for r in arm_rows:
            g = r["group"] or "(filler)"
            by_grp.setdefault(g, []).append(r)
        lines.append(f"\n--- Arm {arm} (non-allow/grouped decisions: {len(arm_rows)}) ---")
        for g in sorted(by_grp):
            actions = [(r["seq"], r["action"]) for r in by_grp[g] if r["action"] != "allow"]
            if actions or g.startswith(("ato_", "ben_")):
                lines.append(f"  {g}: non-allow={actions[:6]}")
    text = "\n".join(lines) + "\n"
    (AUDIT / "plausibility_seed7.txt").write_text(text, encoding="utf-8")
    return text


def main() -> None:
    t0 = time.perf_counter()
    res = {
        "secrets_hits": len(secret_scan()),
        "pii_hits": len(pii_scan()),
        "generator": generator_probe(),
        "recompute": recompute_benchmark(),
        "replay_json_bytes": (ROOT / "dist" / "data" / "replay.json").stat().st_size if (ROOT / "dist" / "data" / "replay.json").exists() else 0,
        "elapsed_s": round(time.perf_counter() - t0, 2),
    }
    plausibility_seed7()
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
