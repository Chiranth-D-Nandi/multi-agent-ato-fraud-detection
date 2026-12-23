# Security Policy

## Reporting a Vulnerability

If you discover a security issue in **ATO Watchtower**, please report it privately via GitHub Security Advisories:

- **Preferred:** Open a private advisory at `https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/security/advisories/new`
- **Scope:** Core Python package (`src/watchtower/`), SQL schemas/queries (`sql/`), GitHub Actions workflows (`.github/workflows/`), and the static Control Room (`static/`).

Do **not** open public issues for suspected vulnerabilities or commit credentials. Please include reproduction steps and expected vs actual behavior. We aim to acknowledge reports within 5 business days.

## Supported Versions

Only the latest commit on the `main` branch is actively maintained.

## Design Notes

- `LLM_MODE=off` is the default (`NullLLM`); no LLM runs in the decision control flow.
- All benchmark streams are 100% synthetic with zero real PII (enforced by `tests/test_no_pii.py`).
- External validation raw datasets stay gitignored (`data/external/`); only aggregates are committed.
- All GitHub Actions workflows are pinned to full commit SHAs with least-privilege `permissions:` blocks.
