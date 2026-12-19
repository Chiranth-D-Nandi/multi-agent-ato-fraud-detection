"""Datapack-per-role access separation (Section 2.3 & 2.6.5).

Meko platform fact: access scoping is NOT a wall around memories inside a datapack —
conversations are shared with everyone who has access to that datapack.
Therefore separation MUST be implemented via separate datapacks (`signals` vs `patterns`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from watchtower.lineage import LineageWriter

if TYPE_CHECKING:
    from watchtower.adapters.base import MekoAdapter

# Principal -> datapack_name -> allowed operations set
ROLE_PERMISSIONS: dict[str, dict[str, frozenset[str]]] = {
    "login_agent": {"signals": frozenset({"read", "write"}), "patterns": frozenset()},
    "device_agent": {"signals": frozenset({"read", "write"}), "patterns": frozenset()},
    "support_agent": {"signals": frozenset({"read", "write"}), "patterns": frozenset()},
    "transaction_agent": {"signals": frozenset({"read", "write"}), "patterns": frozenset()},
    "lead_investigator": {
        "signals": frozenset({"read", "write", "maintain"}),
        "patterns": frozenset({"read", "write", "owner", "promote"}),
    },
    "gate": {
        "signals": frozenset({"read", "write", "maintain"}),
        "patterns": frozenset({"read", "write", "owner", "promote"}),
    },
    "viewer": {"signals": frozenset({"read"}), "patterns": frozenset({"read"})},
    "judge": {"signals": frozenset({"read"}), "patterns": frozenset({"read"})},
    "billing_agent": {"signals": frozenset(), "patterns": frozenset()},
}


def check_role_access(role: str, datapack_name: str, op: str) -> bool:
    dp_map = ROLE_PERMISSIONS.get(role)
    if dp_map is None:
        return False
    allowed = dp_map.get(datapack_name, frozenset())
    op_norm = op.lower()
    if op_norm in ("search", "get", "read", "memory_search", "memory_get", "kb_search", "artifact_get", "conversation_get"):
        return "read" in allowed
    if op_norm in ("add", "write", "memory_add", "kb_add_doc", "artifact_put", "conversation_add", "conversation_create", "trace_emit"):
        return "write" in allowed
    if op_norm in ("promote", "memory_promote"):
        return "promote" in allowed or "owner" in allowed
    return op_norm in allowed


def enforce_access(
    *,
    adapter: MekoAdapter,
    lineage: LineageWriter | None,
    datapack_id: str,
    datapack_name: str,
    principal: str,
    op: str,
    trace_id: str,
    ref_id: str | None = None,
) -> None:
    allowed = adapter.check_access(datapack_id, principal, op) and check_role_access(
        principal, datapack_name, op
    )
    if not allowed:
        reason = (
            f"{principal} has no role on the {datapack_name} datapack — "
            "access is datapack-scoped because Meko shares conversations with everyone "
            "inside a datapack (documented platform behavior)."
        )
        detail: dict[str, Any] = {
            "principal": principal,
            "datapack": datapack_name,
            "datapack_id": datapack_id,
            "op": op,
            "reason": reason,
        }
        if lineage is not None:
            lineage.log(
                trace_id=trace_id,
                actor=principal,
                action="access_deny",
                outcome="deny",
                ref_type="datapack",
                ref_id=ref_id or datapack_id,
                detail=detail,
            )
        from watchtower.adapters.base import AccessDenied

        raise AccessDenied(reason)
