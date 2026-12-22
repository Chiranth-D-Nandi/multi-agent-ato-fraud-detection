"""Base types and context for the 5 deterministic detection agents (Section 2.2 & 2.8)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from watchtower.adapters.base import LLMAdapter, MekoAdapter
from watchtower.bpv import BPVManager
from watchtower.db import Database
from watchtower.lineage import LineageWriter
from watchtower.revocation import RevocationManager


@dataclass(frozen=True)
class Signal:
    kind: str
    text: str
    event_ids: list[str]
    ts: str
    agent: str
    account_id: str
    window: str


@dataclass(frozen=True)
class Decision:
    decision_id: str
    trace_id: str
    event_id: str
    seq: int
    account_id: str
    action: str  # allow | step_up | block
    primary_reason: str
    channels_triggered: list[str]
    evidence_event_ids: list[str]
    memory_ids: list[str]
    sql_checks: list[dict[str, Any]]
    matched_pattern_ids: list[str]
    summary: str
    claims: list[str] = field(default_factory=list)
    ring_ids: list[str] = field(default_factory=list)
    rings: list[dict[str, Any]] = field(default_factory=list)
    memory_shortfall: bool = False


@dataclass
class AgentContext:
    db: Database
    adapter: MekoAdapter
    lineage: LineageWriter
    bpv: BPVManager
    revocation: RevocationManager
    llm: LLMAdapter
    signals_dp_id: str
    patterns_dp_id: str
    cfg: dict[str, Any]
    arm: str
    seed: int
    active_signals_by_account: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    active_signals_by_device: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    sql_cache: list[dict[str, Any]] = field(default_factory=list)
    ring_cache: dict[int, list[Any]] = field(default_factory=dict)


def format_signal_text(
    *,
    kind: str,
    account_id: str,
    human_fact: str,
    event_ids: list[str],
    window: str,
) -> str:
    ev_str = " ".join(f"[evt:{eid}]" for eid in event_ids[:5])
    return f"{kind}: {account_id} — {human_fact}. Evidence: {ev_str} | window={window}"
