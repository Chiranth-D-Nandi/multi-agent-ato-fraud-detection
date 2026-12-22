"""Independent append-only quota ledger (workaround for Meko Cloud issue #587)."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from watchtower.config import load_config_json

UNITS_TABLE: dict[str, int] = {
    "datapack_create": 1,
    "memory_add": 1,
    "memory_search": 1,
    "memory_get": 1,
    "memory_promote": 1,
    "kb_add_doc": 1,
    "kb_search": 1,
    "context_search": 1,
    "conversation_create": 1,
    "conversation_add": 1,
    "conversation_get": 1,
    "artifact_put": 1,
    "artifact_get": 1,
    "trace_emit": 1,
    "selflearning_status": 1,
    "selflearning_query_log": 1,
    "selflearning_shortfalls": 1,
    "selflearning_verify": 1,
}


class QuotaLedger:
    """Append-only JSONL ledger tracking every outbound adapter call."""

    def __init__(self, path: Path, mode: str = "local", run_key: str = "default") -> None:
        self.path = Path(path)
        self.mode = mode
        self.run_key = run_key
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        limits = load_config_json().get("quota_limits_lower_bound", {})
        self.limits: dict[str, int] = {
            "datapacks": int(limits.get("datapacks", 5)),
            "memory_add": int(limits.get("memory_add", 10000)),
            "memory_search": int(limits.get("memory_search", 1000)),
            "storage_mb": int(limits.get("storage_mb", 50)),
            "conversation_add": int(limits.get("conversation_add", 1000)),
        }

    def record(
        self,
        op: str,
        target_datapack: str = "",
        *,
        units: int | None = None,
        mode: str | None = None,
        run_key: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "ts": datetime.now(UTC).isoformat(),
            "op": op,
            "target_datapack": target_datapack,
            "units": UNITS_TABLE.get(op, 1) if units is None else int(units),
            "mode": mode or self.mode,
            "run_key": run_key or self.run_key,
        }
        line = json.dumps(row, separators=(",", ":"), ensure_ascii=True)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return row

    def read_rows(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows.append(json.loads(line))
        return rows

    def summarize(self) -> dict[str, Any]:
        rows = self.read_rows()
        by_op: dict[str, int] = {}
        by_mode: dict[str, int] = {}
        for row in rows:
            op = row.get("op", "unknown")
            units = int(row.get("units", 1))
            by_op[op] = by_op.get(op, 0) + units
            m = row.get("mode", "unknown")
            by_mode[m] = by_mode.get(m, 0) + units

        warnings: list[dict[str, Any]] = []
        for metric, limit in self.limits.items():
            used = by_op.get(metric, 0)
            if metric == "datapacks":
                used = by_op.get("datapack_create", 0)
            if limit > 0 and used >= 0.9 * limit:
                warnings.append(
                    {
                        "metric": metric,
                        "used": used,
                        "limit_lower_bound": limit,
                        "pct": round(100.0 * used / limit, 1),
                    }
                )
        return {
            "total_calls": len(rows),
            "by_op": by_op,
            "by_mode": by_mode,
            "limits_lower_bound": self.limits,
            "warnings": warnings,
            "ledger_path": str(self.path),
            "note": "Independent client-side counter (Meko Cloud issue #587 workaround); limits are Free-tier lower bounds.",
        }
