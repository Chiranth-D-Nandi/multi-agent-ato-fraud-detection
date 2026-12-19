"""LLM adapters: NullLLM (default offline deterministic) + optional OpenAI-compatible."""

from __future__ import annotations

import httpx

from watchtower.adapters.base import LLMAdapter, LLMResult


class NullLLM(LLMAdapter):
    """Deterministic zero-cost offline narration adapter (LLM_MODE=off)."""

    def complete(self, *, system: str, user: str, want_json: bool = False) -> LLMResult:
        text = user.strip()
        if want_json:
            text = '{"summary": "deterministic offline narration"}'
        return LLMResult(text=text, tokens_in=0, tokens_out=0, cache_read_tokens=0, model="null")


class OpenAICompatLLM(LLMAdapter):
    """Optional OpenAI-compatible LLM adapter (used only when LLM_MODE=on and key set)."""

    def __init__(self, *, api_key: str, model: str, base_url: str = "https://api.openai.com/v1") -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")

    def complete(self, *, system: str, user: str, want_json: bool = False) -> LLMResult:
        payload: dict[str, object] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
        }
        if want_json:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        resp = httpx.post(f"{self.base_url}/chat/completions", json=payload, headers=headers, timeout=30.0)
        resp.raise_for_status()
        data = resp.json()
        usage = data.get("usage", {}) or {}
        content = data["choices"][0]["message"]["content"]
        return LLMResult(
            text=content,
            tokens_in=int(usage.get("prompt_tokens", 0)),
            tokens_out=int(usage.get("completion_tokens", 0)),
            cache_read_tokens=int((usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)),
            model=self.model,
        )
