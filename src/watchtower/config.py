"""Configuration loader for ATO Watchtower (single source of truth: config/config.json + env)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = REPO_ROOT / "config" / "config.json"
PRICES_PATH = REPO_ROOT / "config" / "prices.json"
SCHEMA_PATH = REPO_ROOT / "sql" / "schema.sql"
QUERIES_DIR = REPO_ROOT / "sql" / "queries"


def load_config_json(path: Path | None = None) -> dict[str, Any]:
    target = path or CONFIG_PATH
    with target.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_prices_json(path: Path | None = None) -> dict[str, Any]:
    target = path or PRICES_PATH
    with target.open("r", encoding="utf-8") as f:
        return json.load(f)


@dataclass(frozen=True)
class Settings:
    meko_mode: str = "local"
    meko_mcp_url: str = "https://mcp.mekodata.ai/mcp"
    meko_rest_url: str = "https://api.mekodata.ai"
    meko_api_key: str = ""
    meko_datapack_signals_id: str = ""
    meko_datapack_patterns_id: str = ""
    amp_database_url: str = ""
    postgres_dsn: str = "postgresql://ato:ato@localhost:5432/ato"
    db_backend: str = "auto"  # postgres | sqlite | auto
    sqlite_db_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "watchtower.db")
    local_meko_dir: Path = field(default_factory=lambda: REPO_ROOT / "data" / "local")
    quota_ledger_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "quota_ledger.jsonl")
    llm_mode: str = "off"
    llm_api_key: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    demo_token: str = ""
    ato_crash_at: int | None = None
    thresholds: dict[str, Any] = field(default_factory=load_config_json)

    @property
    def effective_dsn(self) -> str:
        return self.amp_database_url or self.postgres_dsn


def load_settings(overrides: dict[str, Any] | None = None) -> Settings:
    raw_crash = os.getenv("ATO_CRASH_AT", "").strip()
    crash_at = int(raw_crash) if raw_crash else None
    kwargs: dict[str, Any] = {
        "meko_mode": os.getenv("MEKO_MODE", "local").strip().lower(),
        "meko_mcp_url": os.getenv("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp").strip(),
        "meko_rest_url": os.getenv("MEKO_REST_URL", "https://api.mekodata.ai").strip(),
        "meko_api_key": os.getenv("MEKO_API_KEY", "").strip(),
        "meko_datapack_signals_id": os.getenv("MEKO_DATAPACK_SIGNALS_ID", "").strip(),
        "meko_datapack_patterns_id": os.getenv("MEKO_DATAPACK_PATTERNS_ID", "").strip(),
        "amp_database_url": os.getenv("AMP_DATABASE_URL", "").strip(),
        "postgres_dsn": os.getenv("POSTGRES_DSN", "postgresql://ato:ato@localhost:5432/ato").strip(),
        "db_backend": os.getenv("DB_BACKEND", "auto").strip().lower(),
        "sqlite_db_path": Path(os.getenv("SQLITE_DB_PATH", str(REPO_ROOT / "data" / "watchtower.db"))),
        "local_meko_dir": Path(os.getenv("LOCAL_MEKO_DIR", str(REPO_ROOT / "data" / "local"))),
        "quota_ledger_path": Path(os.getenv("QUOTA_LEDGER_PATH", str(REPO_ROOT / "data" / "quota_ledger.jsonl"))),
        "llm_mode": os.getenv("LLM_MODE", "off").strip().lower(),
        "llm_api_key": os.getenv("LLM_API_KEY", "").strip(),
        "llm_model": os.getenv("LLM_MODEL", "").strip(),
        "llm_base_url": os.getenv("LLM_BASE_URL", "").strip(),
        "demo_token": os.getenv("DEMO_TOKEN", "").strip(),
        "ato_crash_at": crash_at,
        "thresholds": load_config_json(),
    }
    if overrides:
        kwargs.update(overrides)
    return Settings(**kwargs)
