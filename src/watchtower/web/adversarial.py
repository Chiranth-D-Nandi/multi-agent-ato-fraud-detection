"""Adversarial Lab: Live RBAC Matrix Heatmap & Prompt-Guard Screening (Prompt 13 P5)."""

from __future__ import annotations

from typing import Any

from watchtower.access import check_role_access
from watchtower.core100x.governance import GovernanceEngine
from watchtower.web.model_router import screen_prompt_injection

MATRIX_ROLES = [
    "login_agent",
    "device_agent",
    "support_agent",
    "transaction_agent",
    "billing_agent",
    "lead_investigator",
]
MATRIX_DATAPACKS = ["signals", "patterns"]
MATRIX_OPS = ["read", "write", "promote"]


def build_rbac_matrix() -> dict[str, Any]:
    """Evaluate real `access.check_role_access` policy across every role x datapack x op."""
    rows: list[dict[str, Any]] = []
    denied_count = 0
    allowed_count = 0
    for role in MATRIX_ROLES:
        cells: dict[str, dict[str, bool]] = {}
        for dp in MATRIX_DATAPACKS:
            ops_res: dict[str, bool] = {}
            for op in MATRIX_OPS:
                ok = check_role_access(role, dp, op)
                ops_res[op] = ok
                if ok:
                    allowed_count += 1
                else:
                    denied_count += 1
            cells[dp] = ops_res
        rows.append({"role": role, "datapacks": cells})
    return {
        "roles": MATRIX_ROLES,
        "datapacks": MATRIX_DATAPACKS,
        "ops": MATRIX_OPS,
        "allowed_cells": allowed_count,
        "denied_cells": denied_count,
        "billing_patterns_read": check_role_access("billing_agent", "patterns", "read"),
        "rows": rows,
    }


def evaluate_injection_claim(text: str, *, account: str = "acct_adv_01") -> dict[str, Any]:
    """Screen free-text memory claim via Groq Prompt Guard before EGAP quarantine."""
    guard = screen_prompt_injection(text)
    gov = GovernanceEngine()
    egap_verdict = "quarantine"
    if not guard["quarantined"]:
        pd = gov.submit_memory(
            role="login_agent",
            subject=account,
            claim=text,
            polarity="risk",
            provenance="analyst_verified",
            voters=["login_agent"],
            evidence=["adv_probe"],
            session_id="adversarial_lab",
        )
        egap_verdict = pd.verdict
    return {
        "text": text,
        "account": account,
        "prompt_guard": guard,
        "egap_verdict": egap_verdict,
        "quarantined": bool(guard["quarantined"] or egap_verdict == "quarantine"),
    }
