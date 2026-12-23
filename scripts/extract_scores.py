import json
import re
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORES = ROOT / "out" / "scores"
SCORES.mkdir(parents=True, exist_ok=True)
NOW = datetime.now(UTC).isoformat()

# 1. Coverage summary from audit/coverage.txt (normalize PowerShell UTF-16 if needed)
raw_bytes = (ROOT / "audit" / "coverage.txt").read_bytes()
if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
    cov_text = raw_bytes.decode("utf-16")
    (ROOT / "audit" / "coverage.txt").write_text(cov_text, encoding="utf-8")
else:
    cov_text = raw_bytes.decode("utf-8", errors="replace")
m = re.search(r"TOTAL\s+(\d+)\s+(\d+)\s+(\d+)%", cov_text)
assert m, "Could not parse TOTAL line from audit/coverage.txt"
stmts, miss, pct = int(m.group(1)), int(m.group(2)), int(m.group(3))
(SCORES / "coverage.json").write_text(
    json.dumps(
        {
            "tool": "pytest-cov",
            "ran_at": NOW,
            "statements": stmts,
            "missed": miss,
            "line_coverage_pct": pct,
            "ratchet_fail_under_pct": 75,
            "evidence_path": "audit/coverage.txt",
        },
        indent=2,
    ),
    encoding="utf-8",
)

# 2. Bandit summary from audit/bandit.json
b = json.loads((ROOT / "audit" / "bandit.json").read_text(encoding="utf-8"))
totals = b["metrics"]["_totals"]
(SCORES / "bandit_summary.json").write_text(
    json.dumps(
        {
            "tool": "bandit",
            "ran_at": NOW,
            "loc": totals["loc"],
            "high": totals["SEVERITY.HIGH"],
            "medium": totals["SEVERITY.MEDIUM"],
            "low": totals["SEVERITY.LOW"],
            "nosec": totals["nosec"],
            "medium_false_positives_justified": "docs/HONESTY.md",
            "evidence_path": "audit/bandit.json",
        },
        indent=2,
    ),
    encoding="utf-8",
)

# 3. pip-audit summary from audit/pip_audit.json
pa = json.loads((ROOT / "audit" / "pip_audit.json").read_text(encoding="utf-8"))
deps = pa.get("dependencies", [])
vuln_count = sum(len(d.get("vulns", [])) for d in deps)
affected = [d["name"] for d in deps if d.get("vulns")]
(SCORES / "pip_audit_summary.json").write_text(
    json.dumps(
        {
            "tool": "pip-audit",
            "ran_at": NOW,
            "packages_scanned": len(deps),
            "vulnerabilities_found": vuln_count,
            "affected_packages": affected,
            "prior_finding_fixed": "pytest 8.4.2 CVE-2025-71176 (PYSEC-2026-1845) fixed by upgrading requirements.txt to pytest>=9.0.3,<10",
            "evidence_path": "audit/pip_audit.json",
        },
        indent=2,
    ),
    encoding="utf-8",
)

print(f"WROTE coverage={pct}%, bandit H={totals['SEVERITY.HIGH']} M={totals['SEVERITY.MEDIUM']} L={totals['SEVERITY.LOW']}, pip_audit vulns={vuln_count}/{len(deps)} pkgs")
