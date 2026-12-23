"""Generate human-readable 2-minute decision explanation reports from dist/data/replay.json."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT

REPLAY_PATH = REPO_ROOT / "dist" / "data" / "replay.json"


def render_report(scenario: dict[str, Any], card: dict[str, Any]) -> str:
    ev_ids = list(card.get("evidence_event_ids") or [])
    mem_ids = list(card.get("memory_ids") or [])
    pat_ids = list(card.get("matched_pattern_ids") or [])
    sql_checks = list(card.get("sql_checks") or [])
    rings = list(card.get("rings") or [])
    claims = list(card.get("claims") or [])

    lines = [
        f"# Decision Explanation — `{card.get('decision_id')}` ({scenario['id']}: {scenario['name']})",
        "",
        "> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.",
        "",
        f"- **Account / Entity ID:** `{card.get('account_id', 'n/a')}`",
        f"- **Final Action:** **`{str(card.get('action', 'ALLOW')).upper()}`**",
        f"- **Timestamp:** `{card.get('ts', 'n/a')}`",
        f"- **Channel / Arm:** `{card.get('channel', 'n/a')}` · Arm `{card.get('arm', 'C')}`",
        f"- **Summary:** {card.get('summary') or card.get('primary_reason') or 'n/a'}",
        "",
        "## Signals & Claims",
    ]
    if claims:
        lines.extend(f"- {c}" for c in claims)
    else:
        lines.append("- (No additional claims attached.)")

    sql_str = ", ".join(f"`{s.get('query')}` ({s.get('rows', '?')} rows)" for s in sql_checks) if sql_checks else "none"
    ring_str = ", ".join(f"`{r.get('ring_id')}` ({r.get('accounts')} accounts)" for r in rings) if rings else "none"
    lines.extend([
        "",
        "## Retrievals & Evidence Used",
        f"- **Event IDs:** {', '.join(f'`{e}`' for e in ev_ids) if ev_ids else 'none'}",
        f"- **Memory IDs (`signals`):** {', '.join(f'`{m}`' for m in mem_ids) if mem_ids else 'none'}",
        f"- **Pattern IDs (`patterns`, BPV):** {', '.join(f'`{p}`' for p in pat_ids) if pat_ids else 'none'}",
        f"- **SQL Checks:** {sql_str}",
        f"- **Rings:** {ring_str}",
        "",
        "## Known Limitations",
        "- Generated deterministically from `dist/data/replay.json` (`LLM_MODE=off`; no free-form LLM).",
        "- Synthetic seeded event stream; not calibrated production fraud probabilities.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export 2-minute decision explanation reports")
    parser.add_argument("--scenarios", nargs="+", default=["S1", "S3", "S9"])
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "explanations")
    args = parser.parse_args(argv)

    replay = json.loads(REPLAY_PATH.read_text(encoding="utf-8"))
    by_id = {s["id"].upper(): s for s in replay.get("scenarios", [])}
    args.out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for sid in args.scenarios:
        sc = by_id.get(sid.upper())
        if not sc or not sc.get("cards"):
            continue
        card = sc["cards"][0]
        target = args.out / f"{sc['id'].lower()}_{card['decision_id']}.md"
        target.write_text(render_report(sc, card), encoding="utf-8")
        written.append(str(target))
    print("WROTE:", written)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
