"""Submission pack preflight checker (Item F).

Verifies that every relative link in README.md and docs/SUBMISSION.md resolves,
all required submission assets exist, and the legacy benchmark CSV SHA matches.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_RESULTS_SHA = "8b70d0e70d6c1367b22e734d2cb0f1623791441cd36966e3dae094fe58dc4236"

REQUIRED_FILES = [
    "LICENSE",
    "SECURITY.md",
    "DATASET-LICENSES.md",
    "docs/SUBMISSION.md",
    "docs/MCP-CLIENT.md",
    "docs/examples/mcp-client-config.json",
    "docs/assets/og-card.png",
    "docs/video/captions.srt",
    "docs/video/captions-60s.srt",
    "docs/video/thumbnail.png",
    "docs/video/UPLOAD-DESCRIPTION.md",
    "docs/video/PREFLIGHT.md",
    "docs/screenshots/home.png",
    "docs/screenshots/replay.png",
    "docs/screenshots/traces.png",
    "docs/screenshots/memory.png",
    "docs/screenshots/learning.png",
    "docs/screenshots/benchmark.png",
    "docs/screenshots/architecture.png",
    "out/selflearning/smoke.json",
    "out/selflearning/dashboard_create_attempt_2026-12-23.json",
]


def _check_relative_links(md_path: Path) -> list[str]:
    errors: list[str] = []
    text = md_path.read_text(encoding="utf-8")
    for raw in re.findall(r"\]\(([^)]+)\)", text):
        if raw.startswith(("http://", "https://", "#", "mailto:")):
            continue
        rel = raw.split("#", 1)[0]
        if not rel:
            continue
        target = (md_path.parent / rel).resolve()
        if not target.exists():
            errors.append(f"Broken link in {md_path.relative_to(ROOT)}: {raw}")
    return errors


def _results_csv_sha256() -> str:
    try:
        blob = subprocess.check_output(
            ["git", "show", "HEAD:out/raw/results.csv"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
        )
        return hashlib.sha256(blob).hexdigest()
    except Exception:
        data = (ROOT / "out" / "raw" / "results.csv").read_bytes().replace(b"\r\n", b"\n")
        return hashlib.sha256(data).hexdigest()


def run_preflight() -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_FILES:
        if not (ROOT / rel).exists():
            errors.append(f"Missing required submission file: {rel}")

    for md in (ROOT / "README.md", ROOT / "docs" / "SUBMISSION.md"):
        errors.extend(_check_relative_links(md))

    actual_sha = _results_csv_sha256()
    if actual_sha != EXPECTED_RESULTS_SHA:
        errors.append(
            f"Legacy results.csv SHA mismatch: expected {EXPECTED_RESULTS_SHA}, got {actual_sha}"
        )

    return errors


def main() -> int:
    errors = run_preflight()
    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("SUBMISSION_PREFLIGHT_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
