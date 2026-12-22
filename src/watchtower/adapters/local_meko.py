"""Offline deterministic MekoAdapter backed by SQLite + FTS5 (one DB per datapack)."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Any

from watchtower.access import check_role_access
from watchtower.adapters.base import (
    ArtifactRef,
    KBHit,
    MekoAdapter,
    MemoryHit,
    Message,
    UnsupportedFormat,
)
from watchtower.db import iso_utc
from watchtower.ids import sha256_bytes
from watchtower.quota import QuotaLedger

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024  # 5 MB platform cap
ALLOWED_KB_EXTENSIONS = frozenset({".md", ".markdown"})
TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if len(t) > 1]


def _hashed_bow_cosine(a: str, b: str, dims: int = 128) -> float:
    """Deterministic hashed bag-of-words cosine similarity (offline pseudo-semantic)."""
    ta = _tokenize(a)
    tb = _tokenize(b)
    if not ta or not tb:
        return 0.0
    va = [0.0] * dims
    vb = [0.0] * dims
    for tok in ta:
        idx = int(hashlib.blake2b(tok.encode("utf-8"), digest_size=4).hexdigest(), 16) % dims
        va[idx] += 1.0
    for tok in tb:
        idx = int(hashlib.blake2b(tok.encode("utf-8"), digest_size=4).hexdigest(), 16) % dims
        vb[idx] += 1.0
    dot = sum(x * y for x, y in zip(va, vb, strict=False))
    na = math.sqrt(sum(x * x for x in va))
    nb = math.sqrt(sum(y * y for y in vb))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _fts_query(query: str) -> str:
    tokens = _tokenize(query)
    if not tokens:
        return ""
    # Quote terms so FTS5 syntax characters never throw OperationalError
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(tokens))


DATAPACK_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memories (
  memory_id TEXT PRIMARY KEY,
  memory_seq INTEGER NOT NULL,
  text TEXT NOT NULL,
  kind TEXT NOT NULL,
  tags TEXT NOT NULL,
  evidence TEXT NOT NULL,
  promoted INTEGER NOT NULL DEFAULT 0,
  superseded_by TEXT,
  created_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  memory_id UNINDEXED,
  text,
  kind,
  tags
);
CREATE TABLE IF NOT EXISTS kb_docs (
  doc_id TEXT PRIMARY KEY,
  path TEXT NOT NULL,
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
  doc_id UNINDEXED,
  title,
  content
);
CREATE TABLE IF NOT EXISTS conversations (
  conv_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  msg_id INTEGER PRIMARY KEY AUTOINCREMENT,
  conv_id TEXT NOT NULL REFERENCES conversations(conv_id),
  seq INTEGER NOT NULL,
  role TEXT NOT NULL,
  text TEXT NOT NULL,
  ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
  artifact_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  data BLOB NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traces (
  trace_card_id TEXT PRIMARY KEY,
  trace_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
"""


class LocalMekoAdapter(MekoAdapter):
    """Deterministic SQLite FTS5 adapter mirroring documented Meko Cloud semantics."""

    def __init__(self, base_dir: Path, quota: QuotaLedger | None = None) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.quota = quota
        self._conns: dict[str, sqlite3.Connection] = {}
        self._dp_names: dict[str, str] = {}
        self._conv_to_dp: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def close(self) -> None:
        for conn in self._conns.values():
            conn.close()
        self._conns.clear()

    def _record_quota(self, op: str, datapack_id: str) -> None:
        if self.quota is not None:
            self.quota.record(op, target_datapack=datapack_id, mode="local")

    def _next_seq(self, dp_id: str, key: str) -> int:
        conn = self._conn_for(dp_id)
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        nxt = (int(row["value"]) if row else 0) + 1
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(nxt)),
        )
        conn.commit()
        return nxt

    def _conn_for(self, datapack_id: str) -> sqlite3.Connection:
        if datapack_id in self._conns:
            return self._conns[datapack_id]
        dp_name = self._dp_names.get(datapack_id, datapack_id)
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", dp_name)
        db_path = self.base_dir / f"{safe}.db"
        conn = sqlite3.connect(str(db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous = OFF;")
        conn.executescript(DATAPACK_SCHEMA)
        row = conn.execute("SELECT value FROM meta WHERE key = 'datapack_id'").fetchone()
        if not row:
            conn.execute("INSERT INTO meta (key, value) VALUES ('datapack_id', ?)", (datapack_id,))
            conn.execute("INSERT INTO meta (key, value) VALUES ('datapack_name', ?)", (dp_name,))
            conn.commit()
        self._conns[datapack_id] = conn
        return conn

    def datapack_create(self, name: str, mode: str = "standard") -> str:
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", name)
        dp_id = f"dp_{safe}"
        self._dp_names[dp_id] = name
        conn = self._conn_for(dp_id)
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (mode,),
        )
        conn.commit()
        self._record_quota("datapack_create", dp_id)
        return dp_id

    def memory_add(
        self,
        datapack_id: str,
        text: str,
        *,
        kind: str,
        tags: list[str],
        evidence: list[str],
    ) -> str:
        conn = self._conn_for(datapack_id)
        seq = self._next_seq(datapack_id, "memory_seq")
        digest = hashlib.sha256(f"{datapack_id}:{seq}:{text}".encode()).hexdigest()[:8]
        mem_id = f"mem_{digest}"
        now = iso_utc()
        conn.execute(
            """
            INSERT INTO memories (memory_id, memory_seq, text, kind, tags, evidence, promoted, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (mem_id, seq, text, kind, json.dumps(tags), json.dumps(evidence), now),
        )
        conn.execute(
            "INSERT INTO memories_fts (memory_id, text, kind, tags) VALUES (?, ?, ?, ?)",
            (mem_id, text, kind, " ".join(tags)),
        )
        conn.commit()
        self._record_quota("memory_add", datapack_id)
        return mem_id

    def memory_search(
        self,
        datapack_id: str,
        query: str,
        *,
        top_k: int = 5,
        hybrid: bool = True,
    ) -> list[MemoryHit]:
        conn = self._conn_for(datapack_id)
        fts_q = _fts_query(query)
        candidates: dict[str, dict[str, Any]] = {}

        if fts_q:
            try:
                rows = conn.execute(
                    """
                    SELECT m.*, bm25(memories_fts) AS fts_rank
                    FROM memories_fts
                    JOIN memories m ON m.memory_id = memories_fts.memory_id
                    WHERE memories_fts MATCH ?
                    ORDER BY fts_rank ASC, m.memory_seq DESC
                    LIMIT ?
                    """,
                    (fts_q, max(top_k * 4, 20)),
                ).fetchall()
                for r in rows:
                    d = dict(r)
                    raw_bm25 = float(d.pop("fts_rank") or 0.0)
                    d["bm25_score"] = 1.0 / (1.0 + max(0.0, raw_bm25))
                    candidates[d["memory_id"]] = d
            except sqlite3.OperationalError:
                pass

        # Issue #588 freshness guard: also inspect the most recent memories
        recent_rows = conn.execute(
            "SELECT * FROM memories ORDER BY memory_seq DESC LIMIT ?", (max(top_k * 4, 20),)
        ).fetchall()
        for r in recent_rows:
            d = dict(r)
            if d["memory_id"] not in candidates:
                d["bm25_score"] = 0.0
                candidates[d["memory_id"]] = d

        hits: list[MemoryHit] = []
        for d in candidates.values():
            sem_score = _hashed_bow_cosine(query, d["text"]) if hybrid else 0.0
            bm25_score = float(d.get("bm25_score", 0.0))
            score = (0.55 * bm25_score + 0.45 * sem_score) if hybrid else bm25_score
            if score <= 0.0 and query.strip():
                continue
            hits.append(
                MemoryHit(
                    memory_id=d["memory_id"],
                    datapack_id=datapack_id,
                    text=d["text"],
                    kind=d["kind"],
                    tags=json.loads(d["tags"]),
                    evidence=json.loads(d["evidence"]),
                    score=round(score, 4),
                    memory_seq=int(d["memory_seq"]),
                    promoted=bool(d["promoted"]),
                    superseded_by=d["superseded_by"],
                )
            )
        hits.sort(key=lambda h: (h.score, h.memory_seq), reverse=True)
        self._record_quota("memory_search", datapack_id)
        return hits[:top_k]

    def memory_get(self, datapack_id: str, memory_id: str) -> MemoryHit | None:
        conn = self._conn_for(datapack_id)
        row = conn.execute("SELECT * FROM memories WHERE memory_id = ?", (memory_id,)).fetchone()
        self._record_quota("memory_get", datapack_id)
        if not row:
            return None
        d = dict(row)
        return MemoryHit(
            memory_id=d["memory_id"],
            datapack_id=datapack_id,
            text=d["text"],
            kind=d["kind"],
            tags=json.loads(d["tags"]),
            evidence=json.loads(d["evidence"]),
            score=1.0,
            memory_seq=int(d["memory_seq"]),
            promoted=bool(d["promoted"]),
            superseded_by=d["superseded_by"],
        )

    def memory_promote(self, datapack_id: str, candidate_memory_id: str) -> str:
        """One-way irreversible promotion into collective memory."""
        conn = self._conn_for(datapack_id)
        row = conn.execute(
            "SELECT * FROM memories WHERE memory_id = ?", (candidate_memory_id,)
        ).fetchone()
        if not row:
            raise KeyError(f"Candidate memory not found: {candidate_memory_id}")
        if int(row["promoted"]) == 1:
            self._record_quota("memory_promote", datapack_id)
            return candidate_memory_id
        conn.execute(
            "UPDATE memories SET promoted = 1 WHERE memory_id = ?", (candidate_memory_id,)
        )
        conn.commit()
        self._record_quota("memory_promote", datapack_id)
        return candidate_memory_id

    def kb_add_doc(self, datapack_id: str, path: str) -> str:
        p = Path(path)
        if p.suffix.lower() not in ALLOWED_KB_EXTENSIONS:
            raise UnsupportedFormat(
                f"Only Markdown (.md) is supported for KB ingestion (rejected {p.suffix!r}; "
                "Meko issues #576/#577/#538)."
            )
        content = p.read_text(encoding="utf-8")
        title = p.stem
        for line in content.splitlines():
            if line.startswith("#"):
                title = line.lstrip("#").strip()
                break
        doc_id = f"kb_{hashlib.sha256(f'{datapack_id}:{p.name}:{content}'.encode()).hexdigest()[:8]}"
        conn = self._conn_for(datapack_id)
        conn.execute(
            "INSERT OR REPLACE INTO kb_docs (doc_id, path, title, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (doc_id, str(p), title, content, iso_utc()),
        )
        conn.execute("DELETE FROM kb_fts WHERE doc_id = ?", (doc_id,))
        conn.execute("INSERT INTO kb_fts (doc_id, title, content) VALUES (?, ?, ?)", (doc_id, title, content))
        conn.commit()
        self._record_quota("kb_add_doc", datapack_id)
        return doc_id

    def kb_search(self, datapack_id: str, query: str, *, top_k: int = 5) -> list[KBHit]:
        conn = self._conn_for(datapack_id)
        fts_q = _fts_query(query)
        hits: list[KBHit] = []
        if fts_q:
            try:
                rows = conn.execute(
                    """
                    SELECT d.doc_id, d.path, d.title, d.content, bm25(kb_fts) AS rank
                    FROM kb_fts
                    JOIN kb_docs d ON d.doc_id = kb_fts.doc_id
                    WHERE kb_fts MATCH ?
                    ORDER BY rank ASC
                    LIMIT ?
                    """,
                    (fts_q, top_k),
                ).fetchall()
                for r in rows:
                    raw = float(r["rank"] or 0.0)
                    hits.append(
                        KBHit(
                            doc_id=r["doc_id"],
                            datapack_id=datapack_id,
                            path=r["path"],
                            title=r["title"],
                            snippet=r["content"][:280].strip(),
                            score=round(1.0 / (1.0 + max(0.0, raw)), 4),
                        )
                    )
            except sqlite3.OperationalError:
                pass
        self._record_quota("kb_search", datapack_id)
        return hits[:top_k]

    def conversation_create(self, datapack_id: str, title: str) -> str:
        conn = self._conn_for(datapack_id)
        seq = self._next_seq(datapack_id, "conv_seq")
        conv_id = f"conv_{hashlib.sha256(f'{datapack_id}:{seq}:{title}'.encode()).hexdigest()[:8]}"
        conn.execute(
            "INSERT INTO conversations (conv_id, title, created_at) VALUES (?, ?, ?)",
            (conv_id, title, iso_utc()),
        )
        conn.commit()
        self._conv_to_dp[conv_id] = datapack_id
        self._record_quota("conversation_create", datapack_id)
        return conv_id

    def conversation_add_message(self, conv_id: str, role: str, text: str) -> None:
        dp_id = self._conv_to_dp.get(conv_id)
        if dp_id is None:
            raise KeyError(f"Unknown conversation id: {conv_id}")
        conn = self._conn_for(dp_id)
        row = conn.execute(
            "SELECT COALESCE(max(seq), 0) AS m FROM messages WHERE conv_id = ?", (conv_id,)
        ).fetchone()
        seq = int(row["m"]) + 1
        conn.execute(
            "INSERT INTO messages (conv_id, seq, role, text, ts) VALUES (?, ?, ?, ?, ?)",
            (conv_id, seq, role, text, iso_utc()),
        )
        conn.commit()
        self._record_quota("conversation_add", dp_id)

    def conversation_get(self, conv_id: str) -> list[Message]:
        dp_id = self._conv_to_dp.get(conv_id)
        if dp_id is None:
            raise KeyError(f"Unknown conversation id: {conv_id}")
        conn = self._conn_for(dp_id)
        rows = conn.execute(
            "SELECT role, text, ts, seq FROM messages WHERE conv_id = ? ORDER BY seq ASC",
            (conv_id,),
        ).fetchall()
        self._record_quota("conversation_get", dp_id)
        return [Message(role=r["role"], text=r["text"], ts=r["ts"], seq=int(r["seq"])) for r in rows]

    def artifact_put(self, datapack_id: str, name: str, data: bytes) -> ArtifactRef:
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"Artifact exceeds 5 MB cap ({len(data)} bytes)")
        digest = sha256_bytes(data)
        art_id = name if name.startswith("card_") else f"art_{digest[:12]}"
        conn = self._conn_for(datapack_id)
        conn.execute(
            """
            INSERT OR REPLACE INTO artifacts (artifact_id, name, sha256, size_bytes, data, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (art_id, name, digest, len(data), data, iso_utc()),
        )
        conn.commit()
        self._record_quota("artifact_put", datapack_id)
        return ArtifactRef(
            artifact_id=art_id,
            datapack_id=datapack_id,
            name=name,
            sha256=digest,
            size_bytes=len(data),
        )

    def artifact_get(self, datapack_id: str, artifact_id: str) -> bytes:
        conn = self._conn_for(datapack_id)
        row = conn.execute(
            "SELECT data FROM artifacts WHERE artifact_id = ?", (artifact_id,)
        ).fetchone()
        self._record_quota("artifact_get", datapack_id)
        if not row:
            raise KeyError(f"Artifact not found: {artifact_id}")
        return bytes(row["data"])

    def trace_emit(self, datapack_id: str, trace: dict[str, Any]) -> str:
        conn = self._conn_for(datapack_id)
        card_id = str(trace.get("artifact_id") or trace.get("trace_id") or f"trc_{self._next_seq(datapack_id, 'trace_seq'):06d}")
        conn.execute(
            "INSERT OR REPLACE INTO traces (trace_card_id, trace_json, created_at) VALUES (?, ?, ?)",
            (card_id, json.dumps(trace, default=str), iso_utc()),
        )
        conn.commit()
        self._record_quota("trace_emit", datapack_id)
        return card_id

    def check_access(self, datapack_id: str, role: str, op: str) -> bool:
        dp_name = self._dp_names.get(datapack_id)
        if dp_name is None:
            conn = self._conn_for(datapack_id)
            row = conn.execute("SELECT value FROM meta WHERE key = 'datapack_name'").fetchone()
            dp_name = row["value"] if row else datapack_id.removeprefix("dp_")
            self._dp_names[datapack_id] = dp_name
        return check_role_access(role, dp_name, op)

    def _sl_unavailable(self) -> dict[str, Any]:
        return {
            "available": False,
            "reason": "self-learning is a Meko Cloud feature; run scripts/selflearning_smoke.py with MEKO_MODE=cloud",
        }

    def selflearning_status(self, datapack_id: str) -> dict[str, Any]:
        self._record_quota("selflearning_status", datapack_id)
        return self._sl_unavailable()

    def selflearning_query_log(self, datapack_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        self._record_quota("selflearning_query_log", datapack_id)
        return [self._sl_unavailable()]

    def selflearning_shortfalls(self, datapack_id: str) -> list[dict[str, Any]]:
        self._record_quota("selflearning_shortfalls", datapack_id)
        return [self._sl_unavailable()]

    def selflearning_verify(
        self, datapack_id: str, *, prompt: str, expected: str | None = None
    ) -> dict[str, Any]:
        self._record_quota("selflearning_verify", datapack_id)
        return self._sl_unavailable()
