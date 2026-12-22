"""Exact MekoAdapter and LLMAdapter contracts (Section 2.3)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class UnsupportedFormat(ValueError):
    """Raised when a non-Markdown document is passed to kb_add_doc (#576/#577/#538)."""


class AccessDenied(PermissionError):
    """Raised when a principal attempts an unauthorized operation on a datapack."""


@dataclass(frozen=True)
class MemoryHit:
    memory_id: str
    datapack_id: str
    text: str
    kind: str
    tags: list[str]
    evidence: list[str]
    score: float
    memory_seq: int = 0
    promoted: bool = False
    superseded_by: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class KBHit:
    doc_id: str
    datapack_id: str
    path: str
    title: str
    snippet: str
    score: float


@dataclass(frozen=True)
class Message:
    role: str
    text: str
    ts: str
    seq: int


@dataclass(frozen=True)
class ArtifactRef:
    artifact_id: str
    datapack_id: str
    name: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class LLMResult:
    text: str
    tokens_in: int = 0
    tokens_out: int = 0
    cache_read_tokens: int = 0
    model: str = "null"


class MekoAdapter(ABC):
    """All Meko traffic in the system goes through this interface."""

    @abstractmethod
    def datapack_create(self, name: str, mode: str = "standard") -> str: ...

    @abstractmethod
    def memory_add(
        self,
        datapack_id: str,
        text: str,
        *,
        kind: str,
        tags: list[str],
        evidence: list[str],
    ) -> str: ...

    @abstractmethod
    def memory_search(
        self,
        datapack_id: str,
        query: str,
        *,
        top_k: int = 5,
        hybrid: bool = True,
    ) -> list[MemoryHit]: ...

    @abstractmethod
    def memory_get(self, datapack_id: str, memory_id: str) -> MemoryHit | None: ...

    @abstractmethod
    def memory_promote(self, datapack_id: str, candidate_memory_id: str) -> str: ...

    @abstractmethod
    def kb_add_doc(self, datapack_id: str, path: str) -> str: ...

    @abstractmethod
    def kb_search(self, datapack_id: str, query: str, *, top_k: int = 5) -> list[KBHit]: ...

    @abstractmethod
    def conversation_create(self, datapack_id: str, title: str) -> str: ...

    @abstractmethod
    def conversation_add_message(self, conv_id: str, role: str, text: str) -> None: ...

    @abstractmethod
    def conversation_get(self, conv_id: str) -> list[Message]: ...

    @abstractmethod
    def artifact_put(self, datapack_id: str, name: str, data: bytes) -> ArtifactRef: ...

    @abstractmethod
    def artifact_get(self, datapack_id: str, artifact_id: str) -> bytes: ...

    @abstractmethod
    def trace_emit(self, datapack_id: str, trace: dict[str, Any]) -> str: ...

    @abstractmethod
    def check_access(self, datapack_id: str, role: str, op: str) -> bool: ...

    # Meko self-learning (cloud-only; local returns honest unavailable shape)
    @abstractmethod
    def selflearning_status(self, datapack_id: str) -> dict[str, Any]: ...

    @abstractmethod
    def selflearning_query_log(self, datapack_id: str, *, limit: int = 20) -> list[dict[str, Any]]: ...

    @abstractmethod
    def selflearning_shortfalls(self, datapack_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def selflearning_verify(
        self, datapack_id: str, *, prompt: str, expected: str | None = None
    ) -> dict[str, Any]: ...


class LLMAdapter(ABC):
    @abstractmethod
    def complete(self, *, system: str, user: str, want_json: bool = False) -> LLMResult: ...
