"""Adapter factory selecting local vs cloud Meko and NullLLM vs OpenAI-compat."""

from __future__ import annotations

from watchtower.adapters.base import LLMAdapter, MekoAdapter
from watchtower.adapters.cloud_meko import CloudMekoAdapter
from watchtower.adapters.llm import NullLLM, OpenAICompatLLM
from watchtower.adapters.local_meko import LocalMekoAdapter
from watchtower.config import Settings, load_settings
from watchtower.lineage import LineageWriter
from watchtower.quota import QuotaLedger


def get_adapter(
    settings: Settings | None = None,
    *,
    quota: QuotaLedger | None = None,
    lineage: LineageWriter | None = None,
) -> MekoAdapter:
    s = settings or load_settings()
    q = quota or QuotaLedger(s.quota_ledger_path, mode=s.meko_mode)
    if s.meko_mode == "cloud":
        if not s.meko_api_key:
            raise ValueError("MEKO_MODE=cloud requires MEKO_API_KEY to be set")
        dp_names = {}
        if s.meko_datapack_signals_id:
            dp_names[s.meko_datapack_signals_id] = "signals"
        if s.meko_datapack_patterns_id:
            dp_names[s.meko_datapack_patterns_id] = "patterns"
        return CloudMekoAdapter(
            mcp_url=s.meko_mcp_url,
            rest_url=s.meko_rest_url,
            api_key=s.meko_api_key,
            quota=q,
            lineage=lineage,
            dp_names=dp_names,
        )
    return LocalMekoAdapter(s.local_meko_dir, quota=q)


def get_llm(settings: Settings | None = None) -> LLMAdapter:
    s = settings or load_settings()
    if s.llm_mode == "on" and s.llm_api_key and s.llm_model:
        return OpenAICompatLLM(
            api_key=s.llm_api_key,
            model=s.llm_model,
            base_url=s.llm_base_url or "https://api.openai.com/v1",
        )
    return NullLLM()
