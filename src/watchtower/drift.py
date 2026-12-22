"""Deterministic, events-only drift monitoring (Section 5).

Never reads ground-truth labels (`is_planted_ato`, `planted_group`, `benign_group`).
Implements:
  - Population Stability Index (PSI) against fixed baseline quantile bins
  - Two-sample Kolmogorov-Smirnov (KS) statistic
  - Memory staleness check for live patterns whose evidence window diverged
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from typing import Any

from watchtower.lineage import LineageWriter

FEATURES = (
    "login_fail_rate",
    "distinct_devices_per_account",
    "geo_entropy",
    "support_contact_share",
    "small_txn_rate",
    "reset_rate",
)


@dataclass(frozen=True)
class DriftAlert:
    session_k: int
    prev_session_k: int
    feature: str
    psi: float
    ks_stat: float
    prev_mean: float
    curr_mean: float
    kind: str  # data_drift | memory_staleness
    message: str
    pattern_id: str | None = None


def _shannon_entropy(items: list[str]) -> float:
    if not items:
        return 0.0
    counts = Counter(items)
    n = len(items)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def extract_feature_samples(events: list[dict[str, Any]], *, window_size: int = 50) -> dict[str, list[float]]:
    """Split a session's events into sub-windows and compute per-window feature distributions."""
    if not events:
        return {f: [0.0] for f in FEATURES}
    ordered = sorted(events, key=lambda e: int(e.get("seq", 0)))
    step = max(10, min(window_size, max(10, len(ordered) // 5)))
    samples: dict[str, list[float]] = {f: [] for f in FEATURES}
    for i in range(0, len(ordered), step):
        chunk = ordered[i : i + step]
        if len(chunk) < 5:
            continue
        n = len(chunk)
        accts = {e["account_id"] for e in chunk}
        devs = {e.get("device_id") for e in chunk if e.get("device_id")}
        geos = [str(e["geo"]) for e in chunk if e.get("geo")]
        samples["login_fail_rate"].append(sum(1 for e in chunk if e["event_type"] == "login_fail") / n)
        samples["distinct_devices_per_account"].append(len(devs) / max(1, len(accts)))
        samples["geo_entropy"].append(_shannon_entropy(geos))
        samples["support_contact_share"].append(sum(1 for e in chunk if e["event_type"] == "support_contact") / n)
        samples["small_txn_rate"].append(sum(1 for e in chunk if e["event_type"] == "small_txn") / n)
        samples["reset_rate"].append(
            sum(1 for e in chunk if e["event_type"] in ("password_reset_request", "password_reset_confirm")) / n
        )
    for f in FEATURES:
        if not samples[f]:
            samples[f] = [0.0]
    return samples


def compute_session_summary(events: list[dict[str, Any]]) -> dict[str, float]:
    if not events:
        return {f: 0.0 for f in FEATURES}
    n = len(events)
    accts = {e["account_id"] for e in events}
    devs = {e.get("device_id") for e in events if e.get("device_id")}
    geos = [str(e["geo"]) for e in events if e.get("geo")]
    return {
        "login_fail_rate": round(sum(1 for e in events if e["event_type"] == "login_fail") / n, 4),
        "distinct_devices_per_account": round(len(devs) / max(1, len(accts)), 4),
        "geo_entropy": round(_shannon_entropy(geos), 4),
        "support_contact_share": round(sum(1 for e in events if e["event_type"] == "support_contact") / n, 4),
        "small_txn_rate": round(sum(1 for e in events if e["event_type"] == "small_txn") / n, 4),
        "reset_rate": round(
            sum(1 for e in events if e["event_type"] in ("password_reset_request", "password_reset_confirm")) / n, 4
        ),
    }


def compute_psi(base: list[float], curr: list[float], *, bins: int = 5, eps: float = 0.05) -> float:
    if not base or not curr:
        return 0.0
    sb = sorted(base)
    edges = [sb[int(i * (len(sb) - 1) / bins)] for i in range(1, bins)]
    # Ensure strictly increasing cut points if possible
    uniq_edges = sorted(set(edges))
    if not uniq_edges:
        # Constant baseline — measure shift via mean difference proxy
        mb = sum(base) / len(base)
        mc = sum(curr) / len(curr)
        return round(abs(mc - mb) * 10.0, 4)

    def bucketize(vals: list[float]) -> list[float]:
        counts = [0] * (len(uniq_edges) + 1)
        for v in vals:
            idx = 0
            while idx < len(uniq_edges) and v > uniq_edges[idx]:
                idx += 1
            counts[idx] += 1
        total = max(1, len(vals))
        raw = [(c / total) + eps for c in counts]
        s = sum(raw)
        return [x / s for x in raw]

    p = bucketize(base)
    q = bucketize(curr)
    psi = sum((qi - pi) * math.log(qi / pi) for pi, qi in zip(p, q, strict=False))
    return round(abs(psi), 4)


def compute_ks(base: list[float], curr: list[float]) -> float:
    if not base or not curr:
        return 0.0
    sb = sorted(base)
    sc = sorted(curr)
    all_vals = sorted(set(sb + sc))
    nb = len(sb)
    nc = len(sc)
    ib = 0
    ic = 0
    max_d = 0.0
    for v in all_vals:
        while ib < nb and sb[ib] <= v:
            ib += 1
        while ic < nc and sc[ic] <= v:
            ic += 1
        d = abs((ib / nb) - (ic / nc))
        if d > max_d:
            max_d = d
    return round(max_d, 4)


class DriftMonitor:
    def __init__(
        self,
        *,
        psi_threshold: float = 0.2,
        ks_threshold: float = 0.25,
        lineage: LineageWriter | None = None,
    ) -> None:
        self.psi_threshold = psi_threshold
        self.ks_threshold = ks_threshold
        self.lineage = lineage

    def compare_sessions(
        self,
        *,
        prev_session_k: int,
        prev_events: list[dict[str, Any]],
        curr_session_k: int,
        curr_events: list[dict[str, Any]],
    ) -> list[DriftAlert]:
        base = extract_feature_samples(prev_events)
        curr = extract_feature_samples(curr_events)
        alerts: list[DriftAlert] = []
        base_sum = compute_session_summary(prev_events)
        curr_sum = compute_session_summary(curr_events)
        for feat in FEATURES:
            psi = compute_psi(base[feat], curr[feat])
            ks = compute_ks(base[feat], curr[feat])
            pm = base_sum[feat]
            cm = curr_sum[feat]
            # Require a meaningful whole-session shift (>= 0.10) alongside PSI/KS
            # so finite-sample jitter in stationary sessions does not false-alert.
            if abs(cm - pm) >= 0.10 and (psi >= self.psi_threshold or ks >= self.ks_threshold):
                direction = "rose" if cm >= pm else "fell"
                msg = (
                    f"Attack behavior shifted between session {prev_session_k} and {curr_session_k}: "
                    f"{feat} {direction} from {pm:.4f} to {cm:.4f} (PSI={psi:.3f}, KS={ks:.3f})."
                )
                alert = DriftAlert(
                    session_k=curr_session_k,
                    prev_session_k=prev_session_k,
                    feature=feat,
                    psi=psi,
                    ks_stat=ks,
                    prev_mean=pm,
                    curr_mean=cm,
                    kind="data_drift",
                    message=msg,
                )
                alerts.append(alert)
                if self.lineage is not None:
                    self.lineage.log(
                        trace_id=f"trc_drift_s{curr_session_k}_{feat}",
                        actor="pipeline",
                        action="drift_alert",
                        outcome="ok",
                        ref_type="sql",
                        ref_id="q7_session_features",
                        detail={
                            "kind": "data_drift",
                            "feature": feat,
                            "psi": psi,
                            "ks_stat": ks,
                            "prev_session_k": prev_session_k,
                            "session_k": curr_session_k,
                            "prev_mean": pm,
                            "curr_mean": cm,
                        },
                    )
        return alerts

    def check_pattern_staleness(
        self,
        *,
        pattern_id: str,
        origin_session_k: int,
        origin_events: list[dict[str, Any]],
        curr_session_k: int,
        curr_events: list[dict[str, Any]],
        fp_count: int = 0,
        fp_trigger_count: int = 2,
    ) -> DriftAlert | None:
        base = extract_feature_samples(origin_events)
        curr = extract_feature_samples(curr_events)
        base_sum = compute_session_summary(origin_events)
        curr_sum = compute_session_summary(curr_events)
        worst_feat = ""
        worst_psi = 0.0
        worst_ks = 0.0
        worst_delta = 0.0
        for feat in FEATURES:
            psi = compute_psi(base[feat], curr[feat])
            ks = compute_ks(base[feat], curr[feat])
            delta = abs(curr_sum[feat] - base_sum[feat])
            if delta >= 0.10 and psi > worst_psi:
                worst_psi = psi
                worst_ks = ks
                worst_feat = feat
                worst_delta = delta

        if fp_count >= fp_trigger_count or (worst_delta >= 0.10 and worst_psi >= self.psi_threshold):
            msg = (
                f"Pattern {pattern_id} (from session {origin_session_k}) flagged stale in session {curr_session_k}: "
                f"fp_count={fp_count}, max PSI={worst_psi:.3f} on {worst_feat}."
            )
            alert = DriftAlert(
                session_k=curr_session_k,
                prev_session_k=origin_session_k,
                feature=worst_feat or "fp_count",
                psi=worst_psi,
                ks_stat=worst_ks,
                prev_mean=0.0,
                curr_mean=float(fp_count),
                kind="memory_staleness",
                message=msg,
                pattern_id=pattern_id,
            )
            if self.lineage is not None:
                self.lineage.log(
                    trace_id=f"trc_stale_s{curr_session_k}_{pattern_id}",
                    actor="pipeline",
                    action="drift_alert",
                    outcome="ok",
                    ref_type="pattern",
                    ref_id=pattern_id,
                    detail={
                        "kind": "memory_staleness",
                        "pattern_id": pattern_id,
                        "origin_session_k": origin_session_k,
                        "session_k": curr_session_k,
                        "fp_count": fp_count,
                        "psi": worst_psi,
                        "feature": worst_feat,
                    },
                )
            return alert
        return None
