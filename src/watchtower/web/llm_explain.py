"""Real OpenAI-compatible LLM explanation helper (Prompt 12 L3).

Hard rules:
- Code decides, models narrate: verdict is ALWAYS passed through byte-identical.
- Execute or error: zero silent fallbacks to canned sentences.
- Keys stay in env only; never returned by any helper.
"""

from __future__ import annotations

import os
import time
from typing import Any

from watchtower.adapters.llm import OpenAICompatLLM
from watchtower.config import load_settings

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"


class LLMUnavailableError(RuntimeError):
    """Raised when LLM env vars are missing or LLM_MODE != on."""


class LLMProviderError(RuntimeError):
    """Raised when the upstream OpenAI-compatible endpoint fails."""


def health_llm_info() -> dict[str, Any]:
    """Return non-secret LLM configuration state for /api/health."""
    settings = load_settings()
    api_key = settings.llm_api_key or os.getenv("OPENAI_API_KEY", "").strip()
    configured = bool(settings.llm_mode == "on" and api_key and settings.llm_model)
    return {
        "llm_mode": settings.llm_mode,
        "llm_model": settings.llm_model or None,
        "llm_configured": configured,
    }


def get_live_llm_client() -> OpenAICompatLLM:
    """Construct OpenAICompatLLM from env or raise LLMUnavailableError."""
    settings = load_settings()
    api_key = settings.llm_api_key or os.getenv("OPENAI_API_KEY", "").strip()
    missing: list[str] = []
    if settings.llm_mode != "on":
        missing.append("LLM_MODE=on")
    if not api_key:
        missing.append("LLM_API_KEY")
    if not settings.llm_model:
        missing.append("LLM_MODEL")
    if missing:
        raise LLMUnavailableError(
            "Real LLM call requires env vars: " + ", ".join(missing)
        )
    base_url = settings.llm_base_url or DEFAULT_OPENAI_BASE_URL
    return OpenAICompatLLM(api_key=api_key, model=settings.llm_model, base_url=base_url)


def _detect_disagreement(verdict: str, text: str) -> bool:
    v = verdict.upper()
    low = text.lower()
    if v in ("BLOCK", "DENY", "QUARANTINED") and "should be allowed" in low:
        return True
    return v == "ALLOW" and "should be blocked" in low


def explain_with_llm(
    *,
    verdict: str,
    evidence: list[str] | None = None,
    context: dict[str, Any] | None = None,
    question: str = "Explain why this deterministic verdict fired in 2 concise sentences.",
) -> dict[str, Any]:
    """Call the configured OpenAI-compatible LLM and pass verdict through unchanged."""
    client = get_live_llm_client()
    t0 = time.perf_counter()
    ev_list = list(evidence or [])
    ctx_map = dict(context or {})

    system_prompt = (
        "You are an account-takeover fraud analyst narrator. "
        "The verdict has ALREADY been decided by deterministic SQL and specialist agents. "
        "Explain ONLY the supplied facts concisely in plain English. "
        "Never invent event IDs, amounts, or memory IDs. Never override the verdict."
    )
    user_prompt = (
        f"Verdict (fixed, do not change): {verdict}\n"
        f"Evidence items: {ev_list}\n"
        f"Context: {ctx_map}\n"
        f"Task: {question}"
    )

    try:
        res = client.complete(system=system_prompt, user=user_prompt, want_json=False)
    except Exception as exc:
        raise LLMProviderError(f"{type(exc).__name__}: {exc}") from exc

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "model": res.model,
        "tokens_in": res.tokens_in,
        "tokens_out": res.tokens_out,
        "latency_ms": latency_ms,
        "text": res.text,
        "verdict": verdict,
        "disagreement": _detect_disagreement(verdict, res.text),
    }
