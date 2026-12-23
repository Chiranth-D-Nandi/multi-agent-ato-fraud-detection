# OpenSSF Best Practices — Passing-Level Evidence Pack

Repository: `https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection` · Submit at: `https://www.bestpractices.dev/en`.

| Section | Passing Criterion | Status | Concrete Evidence / Artifact URL |
|---|---|---|---|
| **Basics** | Public repository with unique name & clear purpose | Met | `README.md`, GitHub repository URL |
| **Basics** | OSS license (`Apache-2.0`) approved by OSI, stated in repo & metadata | Met | `LICENSE`, `pyproject.toml`, `DATASET-LICENSES.md` |
| **Basics** | Documentation explains how to build, install, test, and run | Met | `README.md`, `docs/MEKO-SETUP.md`, `docs/CHALLENGE-CONTEXTCON-03.md` |
| **Basics** | Active maintenance & English documentation | Met | Commit history on `main`, `docs/*.md` |
| **Change Control** | Public version-controlled repo (`git`) with unique commit history | Met | `https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/commits/main` |
| **Change Control** | Unique version numbers / changelog readiness | Pending human release | `pyproject.toml` (`0.1.0`); signed release `v1.0.0-ctxcon` blocked locally (`gh` absent) |
| **Reporting** | Public bug-reporting tracker & private vulnerability reporting | Met | GitHub Issues, `SECURITY.md` (GitHub Security Advisories, 5-day SLA) |
| **Quality** | Working automated build & test suite run in CI on every push/PR | Met | `.github/workflows/ci.yml`, `verify_all.sh` |
| **Quality** | Code coverage tracked with CI ratchet floor (`79%`, floor `75%`) | Met | `audit/coverage.txt`, `out/scores/coverage.json`, `.github/workflows/ci.yml` |
| **Quality** | Automated linter (`ruff`) clean across `src/`, `tests/`, `scripts/` | Met | `verify_all.sh` step 1, `.github/workflows/ci.yml` |
| **Quality** | Type-check baseline (`mypy`) & Hypothesis fuzzing & fault injection | Met | `out/scores/mypy_summary.json`, `tests/test_fuzz_invariants.py`, `tests/test_fault_injection.py` |
| **Quality** | Scoped governance mutation check | Met | `scripts/mutation_check.py`, `audit/mutation_report.txt`, `out/scores/mutation_summary.json` |
| **Quality** | Automated dependency update monitoring | Met | `.github/dependabot.yml` (`pip`, `npm`, `github-actions`, weekly) |
| **Security** | Least-privilege CI tokens & SHA-pinned GitHub Actions | Met | `.github/workflows/{ci,pages,scorecard,codeql}.yml` (`Token-Permissions: 10/10`) |
| **Security** | No secrets committed; no hardcoded real PII | Met | `tests/test_no_pii.py`, `SECURITY.md`, secret scan in commit receipts |
| **Security** | Vulnerability scanning (`pip-audit 0 CVEs`, `Bandit 0 HIGH`) | Met | `audit/pip_audit.json`, `audit/bandit.json`, `out/scores/{pip_audit,bandit}_summary.json` |
| **Security** | Supply-chain scoring (`OSSF Scorecard`) | Met | `.github/workflows/scorecard.yml`, `out/scores/scorecard_summary.json` (`5.1/10` pre-Dependabot) |
| **Analysis** | SAST (`GitHub CodeQL`) runs on push & weekly | Workflow green | `.github/workflows/codeql.yml`, `out/scores/codeql_summary.json` (human to confirm alert count) |
| **Pending Human** | Branch protection (`main`), Secret Protection toggle, OSBP form submit | Human action | `docs/SCOREBOARD.md` |
