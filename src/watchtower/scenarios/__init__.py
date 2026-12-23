"""Scenario runner package (S1..S6)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from watchtower.scenarios.s1 import run_s1
from watchtower.scenarios.s2 import run_s2
from watchtower.scenarios.s3 import run_s3
from watchtower.scenarios.s4 import run_s4
from watchtower.scenarios.s5 import run_s5
from watchtower.scenarios.s6 import run_s6
from watchtower.scenarios.s7 import run_s7
from watchtower.scenarios.s8 import run_s8
from watchtower.scenarios.s9 import run_s9


def run_all_scenarios(seed: int = 7, work_dir: Path = Path("data"), out_path: Path = Path("out/scenarios.json")) -> list[dict[str, Any]]:
    results = [
        run_s1(seed=seed, work_dir=work_dir),
        run_s2(seed=seed, work_dir=work_dir),
        run_s3(seed=seed, work_dir=work_dir),
        run_s4(seed=seed, work_dir=work_dir),
        run_s5(seed=seed, work_dir=work_dir),
        run_s6(seed=seed, work_dir=work_dir),
        run_s7(seed=seed, work_dir=work_dir / "sessions"),
        run_s8(seed=seed, work_dir=work_dir),
        run_s9(seed=seed, work_dir=work_dir),
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # Save compact summary without huge event payloads in out/scenarios.json
    compact = [
        {
            "id": r["id"],
            "name": r["name"],
            "passed": r["passed"],
            "assertions": r["assertions"],
            "metrics": r["metrics"],
            "card_count": len(r["cards"]),
        }
        for r in results
    ]
    out_path.write_text(json.dumps(compact, indent=2), encoding="utf-8")
    return results
