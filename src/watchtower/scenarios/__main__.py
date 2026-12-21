"""CLI entry point: python -m watchtower.scenarios --all."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from watchtower.scenarios import run_all_scenarios


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ATO Watchtower judge scenarios S1-S6")
    parser.add_argument("--all", action="store_true", help="Run all six scenarios")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", type=str, default="out/scenarios.json")
    args = parser.parse_args(argv)
    if not args.all:
        parser.print_help()
        return 1
    results = run_all_scenarios(seed=args.seed, out_path=Path(args.out))
    summary = [{"id": r["id"], "passed": r["passed"], "assertions": r["assertions"]} for r in results]
    print(json.dumps(summary, indent=2))
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
