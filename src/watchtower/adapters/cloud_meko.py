"""Meko Cloud MCP/REST adapter skeleton (opt-in via MEKO_MODE=cloud).

Hard contract (v2.1.0 schema):
- Always pass `datapack_id` in every tool call.
- NEVER serialize any `scope` argument (retired in v2.1.0).
- All outbound calls are recorded in QuotaLedger (#587).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from watchtower.access import check_role_access
from watchtower.adapters.base import (
    ArtifactRef,
    KBHit,
    MekoAdapter,
    MemoryHit,
    Message,
    UnsupportedFormat,
)
from watchtower.ids import sha256_bytes
from watchtower.lineage import LineageWriter
from watchtower.quota import QuotaLedger

ALLOWED_KB_EXTENSIONS = frozenset({".md", ".markdown"})


def strip_forbidden_scope(payload: dict[str, Any]) -> dict[str, Any]:
    """Assert no `scope` key is ever serialized in outbound MCP/REST payloads."""
    if "scope" in payload:
        raise ValueError("Forbidden retired v2.1.0 argument 'scope' in Meko payload")
    for _k, v in payload.items():
        if isinstance(v, dict):
            strip_forbidden_scope(v)
    return payload


class CloudMekoAdapter(MekoAdapter):
    """MCP streamable-HTTP adapter with REST fallback for Meko Cloud."""

    def __init__(
        self,
        *,
        mcp_url: str,
        rest_url: str,
        api_key: str,
        quota: QuotaLedger | None = None,
        lineage: LineageWriter | None = None,
        dp_names: dict[str, str] | None = None,
    ) -> None:
        self.mcp_url = mcp_url
        self.rest_url = rest_url.rstrip("/")
        self.api_key = api_key
        self.quota = quota
        self.lineage = lineage
        self._dp_names: dict[str, str] = dict(dp_names or {})
        self._tool_map: dict[str, str] = {}
        self._conv_ids: dict[str, str] = {}
        self._client = httpx.Client(
            headers={
                "Authorization": f"Bearer {api_key}",
                "User-Agent": "ato-watchtower/1.0",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            timeout=30.0,
        )

    def _record_quota(self, op: str, datapack_id: str) -> None:
        if self.quota is not None:
            self.quota.record(op, target_datapack=datapack_id, mode="cloud")

    def build_mcp_payload(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Build a JSON-RPC MCP tool payload (never includes retired `scope`)."""
        mapped = self._tool_map.get(tool_name, tool_name)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": mapped, "arguments": dict(arguments)},
        }
        return strip_forbidden_scope(payload)

    def _parse_mcp_response(self, resp: httpx.Response) -> dict[str, Any]:
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if raw:
                        return json.loads(raw)
            return {}
        return resp.json()

    def _unwrap_mcp_result(self, res: dict[str, Any]) -> dict[str, Any]:
        """Unwrap FastMCP `content[0].text` JSON envelope when present."""
        if not isinstance(res, dict):
            return {}
        if "hits" in res or "results" in res or "memory_id" in res or "datapack_id" in res:
            return res
        content = res.get("content")
        if isinstance(content, list) and content:
            first = content[0]
            if isinstance(first, dict) and isinstance(first.get("text"), str):
                try:
                    parsed = json.loads(first["text"])
                    if isinstance(parsed, dict):
                        return parsed
                    if isinstance(parsed, list):
                        return {"hits": parsed}
                except json.JSONDecodeError:
                    return {}
        return res

    def _call_tool(self, tool_name: str, datapack_id: str, arguments: dict[str, Any]) -> Any:
        args = dict(arguments)
        if datapack_id:
            args["datapack_id"] = datapack_id
        payload = self.build_mcp_payload(tool_name, args)
        resp = self._client.post(self.mcp_url, json=payload)
        if resp.status_code == 404 and not self._tool_map:
            self._discover_tools()
            payload = self.build_mcp_payload(tool_name, args)
            resp = self._client.post(self.mcp_url, json=payload)
        resp.raise_for_status()
        self._record_quota(tool_name, datapack_id)
        return self._unwrap_mcp_result(self._parse_mcp_response(resp).get("result", {}))

    def _discover_tools(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        resp = self._client.post(self.mcp_url, json=payload)
        if resp.status_code == 200:
            tools = resp.json().get("result", {}).get("tools", [])
            for t in tools:
                name = t.get("name", "")
                if name:
                    self._tool_map[name] = name
            if self.lineage is not None:
                self.lineage.log(
                    trace_id="cloud_discover",
                    actor="cloud_meko",
                    action="trace_emit",
                    detail={"discovered_tools": list(self._tool_map.keys())},
                )

    def datapack_create(self, name: str, mode: str = "standard") -> str:
        res = self._call_tool("datapack_create", "", {"name": name, "mode": mode})
        dp_id = str(res.get("datapack_id") or name)
        self._dp_names[dp_id] = name
        return dp_id

    def _ensure_conversation(self, datapack_id: str) -> str:
        """Lazily create a trace-nesting conversation_id required by live Meko MCP."""
        if datapack_id in self._conv_ids:
            return self._conv_ids[datapack_id]
        res = self._call_tool("conversation_create", datapack_id, {"title": "watchtower_session"})
        conv_id = str(res.get("id") or res.get("conversation_id") or "")
        if conv_id:
            self._conv_ids[datapack_id] = conv_id
        return conv_id

    def memory_add(
        self,
        datapack_id: str,
        text: str,
        *,
        kind: str,
        tags: list[str],
        evidence: list[str],
    ) -> str:
        conv_id = self._ensure_conversation(datapack_id)
        meta = json.dumps({"kind": kind, "tags": tags, "evidence": evidence})
        res = self._call_tool(
            "memory_add",
            datapack_id,
            {"conversation_id": conv_id, "text": text, "metadata": meta},
        )
        if res.get("memory_id"):
            return str(res["memory_id"])
        results = res.get("results")
        if isinstance(results, list) and results and isinstance(results[0], dict):
            return str(results[0].get("id", ""))
        return ""

    def memory_search(
        self,
        datapack_id: str,
        query: str,
        *,
        top_k: int = 5,
        hybrid: bool = True,
    ) -> list[MemoryHit]:
        del hybrid  # Live Meko MCP schema uses server-side hybrid search without a `hybrid` arg.
        conv_id = self._ensure_conversation(datapack_id)
        res = self._call_tool(
            "memory_search",
            datapack_id,
            {"conversation_id": conv_id, "query": query, "limit": top_k},
        )
        hits: list[MemoryHit] = []
        raw_hits = res.get("hits") if isinstance(res.get("hits"), list) else res.get("results", [])
        for item in raw_hits:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            hits.append(
                MemoryHit(
                    memory_id=str(item.get("memory_id") or item.get("id") or ""),
                    datapack_id=datapack_id,
                    text=str(
                        item.get("text")
                        or item.get("memory")
                        or item.get("body")
                        or item.get("content")
                        or ""
                    ),
                    kind=str(item.get("kind") or meta.get("kind") or ""),
                    tags=list(item.get("tags") or meta.get("tags") or []),
                    evidence=list(item.get("evidence") or meta.get("evidence") or []),
                    score=float(item.get("raw_similarity_score") or item.get("score") or 0.0),
                )
            )
        return hits

    def memory_get(self, datapack_id: str, memory_id: str) -> MemoryHit | None:
        hits = self.memory_search(datapack_id, memory_id, top_k=5)
        for h in hits:
            if h.memory_id == memory_id:
                return h
        return None

    def memory_promote(self, datapack_id: str, candidate_memory_id: str) -> str:
        res = self._call_tool(
            "memory_promote", datapack_id, {"memory_id": candidate_memory_id}
        )
        return str(res.get("memory_id", candidate_memory_id))

    def kb_add_doc(self, datapack_id: str, path: str) -> str:
        p = Path(path)
        if p.suffix.lower() not in ALLOWED_KB_EXTENSIONS:
            raise UnsupportedFormat(f"Only Markdown (.md) is supported (rejected {p.suffix!r})")
        content = p.read_text(encoding="utf-8")
        resp = self._client.post(
            f"{self.rest_url}/v1/datapacks/{datapack_id}/kb",
            json=strip_forbidden_scope({"filename": p.name, "content": content}),
        )
        resp.raise_for_status()
        self._record_quota("kb_add_doc", datapack_id)
        return str(resp.json().get("doc_id", p.stem))

    def kb_search(self, datapack_id: str, query: str, *, top_k: int = 5) -> list[KBHit]:
        res = self._call_tool("knowledgebase_search", datapack_id, {"query": query, "top_k": top_k})
        return [
            KBHit(
                doc_id=str(it.get("doc_id", "")),
                datapack_id=datapack_id,
                path=str(it.get("path", "")),
                title=str(it.get("title", "")),
                snippet=str(it.get("snippet", "")),
                score=float(it.get("score", 0.0)),
            )
            for it in res.get("hits", [])
        ]

    def conversation_create(self, datapack_id: str, title: str) -> str:
        res = self._call_tool("conversation_create", datapack_id, {"title": title})
        return str(res.get("conversation_id", ""))

    def conversation_add_message(self, conv_id: str, role: str, text: str) -> None:
        self._call_tool("conversation_add_message", "", {"conversation_id": conv_id, "role": role, "text": text})

    def conversation_get(self, conv_id: str) -> list[Message]:
        res = self._call_tool("conversation_get", "", {"conversation_id": conv_id})
        return [
            Message(
                role=str(m.get("role", "")),
                text=str(m.get("text", "")),
                ts=str(m.get("ts", "")),
                seq=int(m.get("seq", idx + 1)),
            )
            for idx, m in enumerate(res.get("messages", []))
        ]

    def artifact_put(self, datapack_id: str, name: str, data: bytes) -> ArtifactRef:
        digest = sha256_bytes(data)
        res = self._call_tool(
            "artifact_put",
            datapack_id,
            {"name": name, "content": data.decode("utf-8", errors="replace"), "sha256": digest},
        )
        return ArtifactRef(
            artifact_id=str(res.get("artifact_id", name)),
            datapack_id=datapack_id,
            name=name,
            sha256=digest,
            size_bytes=len(data),
        )

    def artifact_get(self, datapack_id: str, artifact_id: str) -> bytes:
        res = self._call_tool("artifact_get", datapack_id, {"artifact_id": artifact_id})
        content = res.get("content", "")
        return content.encode("utf-8") if isinstance(content, str) else json.dumps(content).encode("utf-8")

    def trace_emit(self, datapack_id: str, trace: dict[str, Any]) -> str:
        ref = self.artifact_put(
            datapack_id,
            str(trace.get("artifact_id", "trace_card")),
            json.dumps(trace, default=str).encode("utf-8"),
        )
        return ref.artifact_id

    def check_access(self, datapack_id: str, role: str, op: str) -> bool:
        dp_name = self._dp_names.get(datapack_id, datapack_id)
        return check_role_access(role, dp_name, op)

    def selflearning_status(self, datapack_id: str) -> dict[str, Any]:
        return dict(self._call_tool("selflearning_status", datapack_id, {}))

    def selflearning_query_log(self, datapack_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        res = self._call_tool("selflearning_query_log", datapack_id, {"limit": limit})
        return list(res.get("entries", res if isinstance(res, list) else []))

    def selflearning_shortfalls(self, datapack_id: str) -> list[dict[str, Any]]:
        res = self._call_tool("selflearning_shortfalls", datapack_id, {})
        return list(res.get("shortfalls", res if isinstance(res, list) else []))

    def selflearning_verify(
        self, datapack_id: str, *, prompt: str, expected: str | None = None
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"prompt": prompt}
        if expected is not None:
            args["expected"] = expected
        return dict(self._call_tool("selflearning_verify", datapack_id, args))
