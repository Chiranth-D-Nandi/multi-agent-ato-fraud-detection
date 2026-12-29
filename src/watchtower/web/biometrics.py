"""Prompt 15 Phase 3: Privacy-Preserving Keystroke Biometrics Lab (Shadow Fusion Signal Only).

Design & Citations:
- CMU Keystroke Dynamics Benchmark (Killourhy & Maxion, 2009): scaled Manhattan distance
  is the top-performing detector across 51 subjects x 400 repetitions (9.62% EER fixed-text).
- NIST SP 800-63B-4: keystroke patterns are probabilistic biometric signals, never a sole
  factor; used strictly as a fusion/step-up shadow signal (BEHAVIOR_DRIFT).
- Content-free privacy guarantee: only salted digraph hashes + dwell/flight ms timings are
  accepted and persisted. Raw keystrokes/phrases are never transmitted or stored.
"""

from __future__ import annotations

import json
import sqlite3
import statistics
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT

_BIO_DB = REPO_ROOT / "data" / "biometrics.db"
_BIO_LOCK = threading.Lock()
_ALLOWED_TIMING_KEYS = ("dwell_ms", "flight_pp_ms", "flight_rp_ms")


def _sanitize_events(raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep strictly content-free fields: digraph_hash + numeric dwell/flight timings."""
    cleaned: list[dict[str, Any]] = []
    for ev in raw_events:
        if not isinstance(ev, dict):
            continue
        dh = str(ev.get("digraph_hash") or "").strip()[:64]
        if not dh:
            continue
        row: dict[str, Any] = {"digraph_hash": dh}
        for k in _ALLOWED_TIMING_KEYS:
            val = ev.get(k)
            if val is not None:
                row[k] = round(max(0.0, float(val)), 3)
        cleaned.append(row)
    return cleaned


class BiometricsStore:
    """SQLite-backed content-free keystroke profile store using CMU scaled Manhattan distance."""

    def __init__(self, db_path: Path = _BIO_DB) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with _BIO_LOCK, sqlite3.connect(str(self.db_path), check_same_thread=False) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS biometric_profiles (
                    account TEXT PRIMARY KEY,
                    n_samples INTEGER NOT NULL,
                    profile_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def enroll(self, account: str, samples: list[Any]) -> dict[str, Any]:
        """Enroll account from >=3 timing samples (content-free)."""
        if not isinstance(samples, list) or len(samples) < 3:
            raise ValueError("At least 3 keystroke timing samples are required for enrollment.")

        per_digraph: dict[str, dict[str, list[float]]] = {}
        global_vals: dict[str, list[float]] = {k: [] for k in _ALLOWED_TIMING_KEYS}

        for sample in samples:
            events = sample if isinstance(sample, list) else (sample.get("events") if isinstance(sample, dict) else [sample])
            cleaned = _sanitize_events(events or [])
            for ev in cleaned:
                dh = ev["digraph_hash"]
                bucket = per_digraph.setdefault(dh, {k: [] for k in _ALLOWED_TIMING_KEYS})
                for k in _ALLOWED_TIMING_KEYS:
                    if k in ev:
                        bucket[k].append(ev[k])
                        global_vals[k].append(ev[k])

        digraph_stats: dict[str, dict[str, dict[str, float]]] = {}
        for dh, metrics in per_digraph.items():
            d_out: dict[str, dict[str, float]] = {}
            for k, vals in metrics.items():
                if not vals:
                    continue
                med = statistics.median(vals)
                mad = statistics.median([abs(v - med) for v in vals]) if len(vals) > 1 else 0.0
                scale = max(12.0, mad * 1.4826)  # floor avoids division blow-up on ultra-tight samples
                d_out[k] = {"median": round(med, 3), "scale": round(scale, 3)}
            if d_out:
                digraph_stats[dh] = d_out

        global_stats: dict[str, dict[str, float]] = {}
        for k, vals in global_vals.items():
            if vals:
                med = statistics.median(vals)
                mad = statistics.median([abs(v - med) for v in vals]) if len(vals) > 1 else 0.0
                global_stats[k] = {"median": round(med, 3), "scale": round(max(15.0, mad * 1.4826), 3)}

        profile = {
            "digraphs": digraph_stats,
            "global": global_stats,
            "contains_raw_text": False,
        }
        now = datetime.now(UTC).isoformat()
        with _BIO_LOCK, sqlite3.connect(str(self.db_path), check_same_thread=False) as conn:
            conn.execute(
                """
                INSERT INTO biometric_profiles(account, n_samples, profile_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(account) DO UPDATE SET
                  n_samples=excluded.n_samples,
                  profile_json=excluded.profile_json,
                  updated_at=excluded.updated_at
                """,
                (account, len(samples), json.dumps(profile), now),
            )
            conn.commit()

        return {
            "ok": True,
            "account": account,
            "n_samples": len(samples),
            "digraph_count": len(digraph_stats),
            "contains_raw_text": False,
            "updated_at": now,
        }

    def verify(self, account: str, sample: Any) -> dict[str, Any]:
        """Compute CMU scaled-Manhattan distance to stored profile (shadow BEHAVIOR_DRIFT signal)."""
        with _BIO_LOCK, sqlite3.connect(str(self.db_path), check_same_thread=False) as conn:
            row = conn.execute(
                "SELECT n_samples, profile_json FROM biometric_profiles WHERE account=?",
                (account,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Account '{account}' is not enrolled. Enroll >=3 samples via POST /api/biometrics/enroll first.")

        n_samples, pjson = row
        profile = json.loads(pjson)
        digraph_stats: dict[str, Any] = profile.get("digraphs", {})
        global_stats: dict[str, Any] = profile.get("global", {})

        events = sample if isinstance(sample, list) else (sample.get("events") if isinstance(sample, dict) else [sample])
        cleaned = _sanitize_events(events or [])
        if not cleaned:
            raise ValueError("Sample must contain at least one timing entry with digraph_hash.")

        dists: list[float] = []
        deviations: list[dict[str, Any]] = []
        matched = 0

        for ev in cleaned:
            dh = ev["digraph_hash"]
            stats_map = digraph_stats.get(dh) or global_stats
            if dh in digraph_stats:
                matched += 1
            for k in _ALLOWED_TIMING_KEYS:
                if k in ev and k in stats_map:
                    med = float(stats_map[k]["median"])
                    scale = max(12.0, float(stats_map[k]["scale"]))
                    d = abs(ev[k] - med) / scale
                    dists.append(d)
                    deviations.append({"digraph_hash": dh, "feature": k, "z_scaled": round(d, 3), "observed_ms": ev[k], "median_ms": med})

        mean_dist = sum(dists) / max(1, len(dists))
        drift_score = round(1.0 - (1.0 / (1.0 + mean_dist / 2.0)), 4)
        deviations.sort(key=lambda x: x["z_scaled"], reverse=True)
        return {
            "account": account,
            "signal": "BEHAVIOR_DRIFT",
            "detector": "cmu_scaled_manhattan",
            "role": "shadow_fusion_only",
            "verdict_impact": "none",
            "distance": round(mean_dist, 4),
            "drift_score": drift_score,
            "cadence_mismatch": drift_score >= 0.45,
            "matched_digraphs": matched,
            "total_events": len(cleaned),
            "n_enrolled_samples": int(n_samples),
            "worst_deviations": deviations[:5],
            "nist_note": "NIST SP 800-63B-4: probabilistic biometric fusion signal only, never a sole authentication or block factor.",
        }


__all__ = ["BiometricsStore"]
