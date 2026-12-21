"""Scenario S6: Crash at seq 813 and resume produces deep-equal metrics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from watchtower.config import load_settings
from watchtower.db import Database
from watchtower.generator.events import generate
from watchtower.lineage import LineageWriter
from watchtower.pipeline import run


def _strip_wallclock(m: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in m.items() if k not in ("latency_p50_ms", "latency_p95_ms")}


def run_s6(seed: int = 7, work_dir: Path = Path("data"), crash_at: int = 813) -> dict[str, Any]:
    meta = generate(seed, work_dir)
    sdir = work_dir / "scenarios" / "s6"
    sdir.mkdir(parents=True, exist_ok=True)

    db1 = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "uninterrupted.db"}))
    db1.init_schema()
    db1.reset_tables()
    r1 = run("C", seed, meta.events_path, db=db1, work_dir=sdir / "u", emit_artifacts=False)
    db1.close()

    db2 = Database(load_settings({"db_backend": "sqlite", "sqlite_db_path": sdir / "resumed.db"}))
    db2.init_schema()
    db2.reset_tables()
    crashed = False
    try:
        run("C", seed, meta.events_path, db=db2, work_dir=sdir / "r", crash_at=crash_at, emit_artifacts=False)
    except KeyboardInterrupt:
        crashed = True

    r2 = run("C", seed, meta.events_path, db=db2, work_dir=sdir / "r", resume=True, emit_artifacts=False)
    lineage = LineageWriter(db2)
    n_cp = lineage.count_action("checkpoint")
    n_res = lineage.count_action("resume")
    db2.close()

    m1 = _strip_wallclock(r1.metrics)
    m2 = _strip_wallclock(r2.metrics)
    assertions = {
        "crashed_at_seq": crashed,
        "metrics_deep_equal": m1 == m2,
        "checkpoint_rows_present": n_cp >= 1,
        "resume_row_present": n_res >= 1,
        "sha256_unchanged": r1.events_sha256 == r2.events_sha256,
    }
    return {
        "id": "S6",
        "name": "Crash and resume (seq 813)",
        "passed": all(assertions.values()),
        "assertions": assertions,
        "metrics": {"crash_at": crash_at, "checkpoints": n_cp, "resumes": n_res, "equal": m1 == m2},
        "events": [],
        "cards": [],
    }
