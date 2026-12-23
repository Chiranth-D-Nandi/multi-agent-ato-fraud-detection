# OpenSSF Best Practices — Passing-Level Evidence Pack

Prepared for human submission at `https://www.bestpractices.dev/en` (`Chiranth-D-Nandi/multi-agent-ato-fraud-detection`).

| Category | Criteria Summary | Repository Artifact / Evidence | Status |
|---|---|---|---|
| **Basics** | Public repo, Apache-2.0 license, README, contribution/description | `LICENSE`, `README.md`, `DATASET-LICENSES.md` | Ready |
| **Change Control** | Git version control, unique semantic tags, history | `https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection` | Ready |
| **Reporting** | Bug-reporting process, private vulnerability reporting (`SECURITY.md`) | `SECURITY.md` (GitHub Security Advisories, 5-day SLA) | Ready |
| **Quality** | Working build/test/lint/CI, coverage ratchet (`79%`, floor `75%`), `ruff` clean | `.github/workflows/ci.yml`, `verify_all.sh`, `out/scores/coverage.json` | Ready |
| **Security** | OSSF Scorecard **`5.1 / 10`** (`Token-Permissions 10`, `Security-Policy 10`, `SAST 10`, `Vulnerabilities 10`, `Dangerous-Workflow 10`) | `.github/workflows/scorecard.yml`, `out/scores/scorecard_summary.json` | Ready |
| **Analysis** | Static analysis (`CodeQL`, `Bandit 0 HIGH`, `mypy` baseline), `pip-audit 0 CVEs`, Hypothesis fuzzing, fault injection | `.github/workflows/codeql.yml`, `audit/bandit.json`, `audit/pip_audit.json`, `tests/test_fuzz_invariants.py`, `tests/test_fault_injection.py` | Ready |
| **Dependabot** | Automated weekly updates for `pip`, `npm`, `github-actions` | `.github/dependabot.yml` | Ready |
| **Pending Human Steps** | Branch protection rule (`main`), Secret Protection toggle, signed GitHub release, CodeQL Security-tab alert confirmation, bestpractices.dev form submit | See `docs/SCOREBOARD.md` human list | Human action |
