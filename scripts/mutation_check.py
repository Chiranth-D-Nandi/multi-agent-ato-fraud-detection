"""B2: Deterministic scoped mutation check on governance core (egap.py, bpv.py, revocation.py).

Runs targeted single-point semantic mutations in isolated temp copies and checks whether
the existing governance unit test suite kills each mutant (works cross-platform on Windows/Linux).
Writes audit/mutation_report.txt and out/scores/mutation_summary.json.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("egap_citation_upper_bound", "src/watchtower/egap.py", "0 < len(event_ids) <= 5", "0 < len(event_ids) <= 99", "tests/test_egap.py"),
    ("egap_ts_window_check", "src/watchtower/egap.py", "delta_min > self.ts_window_min", "delta_min > 999999", "tests/test_egap.py"),
    ("egap_pii_filter_bypass", "src/watchtower/egap.py", "if pii_kind is not None:", "if False:", "tests/test_egap.py"),
    ("egap_dup_check_bypass", "src/watchtower/egap.py", "if self.db.signal_hash_exists(text_hash):", "if False:", "tests/test_egap.py"),
    ("egap_not_found_bypass", "src/watchtower/egap.py", "len(rows) != len(set(event_ids))", "False", "tests/test_egap.py"),
    ("rev_hash_mismatch_bypass", "src/watchtower/revocation.py", "expected_hash != request_hash", "False", "tests/test_revocation.py"),
    ("bpv_already_superseded", "src/watchtower/bpv.py", 'if current.get("superseded_by"):', "if False:", "tests/test_bpv.py"),
    ("bpv_open_marker", "src/watchtower/bpv.py", 'vt = valid_to if valid_to else "open"', 'vt = valid_to if valid_to else "closed"', "tests/test_bpv.py"),
]


def main() -> int:
    results = []
    killed = 0
    survived = 0
    skipped = 0
    lines = ["SCOPED GOVERNANCE MUTATION REPORT (egap.py, bpv.py, revocation.py)", f"Ran at: {datetime.now(UTC).isoformat()}", ""]

    for name, rel_file, target, replacement, test_file in MUTANTS:
        src_path = ROOT / rel_file
        orig = src_path.read_text(encoding="utf-8")
        if target not in orig:
            skipped += 1
            results.append({"mutant": name, "file": rel_file, "status": "skipped_target_not_found"})
            lines.append(f"[SKIP] {name} ({rel_file}) — pattern not found")
            continue

        with tempfile.TemporaryDirectory() as td:
            pkg_src = Path(td) / "src"
            shutil.copytree(ROOT / "src", pkg_src)
            mut_path = pkg_src / Path(rel_file).relative_to("src")
            mut_path.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            runner = (
                f"import sys, os, importlib.util, pytest; "
                f"sys.meta_path = [m for m in sys.meta_path if 'editable' not in repr(m).lower()]; "
                f"sys.path.insert(0, {str(pkg_src)!r}); "
                f"import watchtower; assert str({str(pkg_src)!r}).lower() in watchtower.__file__.lower(), watchtower.__file__; "
                f"raise SystemExit(pytest.main(['-q', '-x', {str(ROOT / test_file)!r}]))"
            )
            proc = subprocess.run(
                [sys.executable, "-c", runner],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if proc.returncode != 0:
                killed += 1
                status = "killed"
            else:
                survived += 1
                status = "survived"
            results.append({"mutant": name, "file": rel_file, "test": test_file, "status": status})
            lines.append(f"[{status.upper()}] {name} ({rel_file} vs {test_file})")

    evaluated = killed + survived
    kill_pct = round(100.0 * killed / evaluated, 1) if evaluated else 0.0
    lines.append("")
    lines.append(f"TOTAL: killed={killed}, survived={survived}, skipped={skipped}, kill_rate={kill_pct}%")
    (ROOT / "audit" / "mutation_report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {
        "tool": "scripts/mutation_check.py (scoped governance core; mutmut requires POSIX fork)",
        "ran_at": datetime.now(UTC).isoformat(),
        "killed": killed,
        "survived": survived,
        "skipped": skipped,
        "evaluated": evaluated,
        "kill_rate_pct": kill_pct,
        "mutants": results,
        "evidence_path": "audit/mutation_report.txt",
    }
    (ROOT / "out" / "scores" / "mutation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"MUTATION: killed={killed} survived={survived} skipped={skipped} kill_rate={kill_pct}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
