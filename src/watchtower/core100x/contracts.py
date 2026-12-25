"""Python dataclass mirrors of packages/contracts/index.ts (frozen contracts)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

Role = Literal[
    "login_agent",
    "device_agent",
    "support_agent",
    "transaction_agent",
    "promo_agent",
    "billing_agent",
    "lead_investigator",
    "gate",
    "analyst",
]

ContextKind = Literal["memory", "sql", "trace", "policy"]
PromotionVerdict = Literal["promote", "quarantine", "review"]
NodeKind = Literal["turn", "retrieval", "sql", "write", "tool", "denial"]
ArmName = Literal["stateless", "vector", "full"]


@dataclass(frozen=True)
class ContextItem:
    kind: ContextKind
    ref: str
    score: float
    provenance: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ContextPack:
    caseId: str
    role: Role
    items: list[ContextItem] = field(default_factory=list)
    rotScore: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "caseId": self.caseId,
            "role": self.role,
            "items": [i.to_dict() for i in self.items],
            "rotScore": self.rotScore,
        }


@dataclass(frozen=True)
class PromotionDecision:
    memoryId: str
    verdict: PromotionVerdict
    voters: list[str]
    evidence: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class DecisionNode:
    id: str
    kind: NodeKind
    agent: str
    parents: list[str]
    latencyMs: float
    tokens: int

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class BenchmarkRun:
    arm: ArmName
    seed: int
    detection: float
    fp: float
    p95: float
    cost: float
    leakage: float

    def to_dict(self) -> dict[str, object]:
        return asdict(self)
