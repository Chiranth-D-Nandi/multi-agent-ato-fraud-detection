"""Phase C: OTEL GenAI Span JSONL Exporter (default file sink: out/otel/spans.jsonl)."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from watchtower.config import REPO_ROOT

_OTEL_LOCK = threading.Lock()
_DEFAULT_SINK = REPO_ROOT / "out" / "otel" / "spans.jsonl"


def emit_genai_span(
    *,
    name: str,
    kind: str = "llm",
    model: str | None = None,
    tokens_in: int = 0,
    tokens_out: int = 0,
    duration_ms: float = 0.0,
    attributes: dict[str, Any] | None = None,
    sink_path: Path | None = None,
) -> dict[str, Any]:
    """Emit one OpenTelemetry GenAI-convention span record to JSONL."""
    target = sink_path or Path(os.getenv("OTEL_SPANS_PATH", str(_DEFAULT_SINK)))
    target.parent.mkdir(parents=True, exist_ok=True)
    span: dict[str, Any] = {
        "trace_id": uuid.uuid4().hex,
        "span_id": uuid.uuid4().hex[:16],
        "name": name,
        "kind": kind,
        "timestamp": datetime.now(UTC).isoformat(),
        "duration_ms": round(float(duration_ms), 2),
        "attributes": {
            "gen_ai.request.model": model or "deterministic",
            "gen_ai.usage.input_tokens": int(tokens_in),
            "gen_ai.usage.output_tokens": int(tokens_out),
            **(attributes or {}),
        },
        "otlp_endpoint_configured": bool(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()),
        "unix_ms": int(time.time() * 1000),
    }
    line = json.dumps(span, sort_keys=True) + "\n"
    with _OTEL_LOCK:
        target.open("a", encoding="utf-8").write(line)
    return span


__all__ = ["emit_genai_span"]
