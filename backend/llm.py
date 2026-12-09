"""Optional LLM bridge: Gemini, OpenAI, Groq, Anthropic over plain REST (httpx).

Every function returns None on any failure so callers fall back to the deterministic simulation.
Selection: LLM_PROVIDER=<name> if that provider has a key, otherwise the first key found in the order
gemini, openai, groq, anthropic.
"""
from __future__ import annotations

import os

import httpx

TIMEOUT = 12.0
ORDER = ("gemini", "openai", "groq", "anthropic")
OPENAI_COMPATIBLE = {
    "openai": ("https://api.openai.com/v1/chat/completions", "OPENAI_API_KEY", "OPENAI_MODEL", "gpt-4o-mini"),
    "groq": ("https://api.groq.com/openai/v1/chat/completions", "GROQ_API_KEY", "GROQ_MODEL", "llama-3.1-8b-instant"),
}


def _key(name: str) -> str | None:
    if name == "gemini":
        return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or None
    return os.getenv(f"{name.upper()}_API_KEY") or None


def provider() -> str | None:
    forced = os.getenv("LLM_PROVIDER", "").strip().lower()
    if forced in ORDER and _key(forced):
        return forced
    for name in ORDER:
        if _key(name):
            return name
    return None


async def complete(system: str, user: str, max_tokens: int = 220, temperature: float = 0.7) -> str | None:
    p = provider()
    if p is None:
        return None
    key = _key(p) or ""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as c:
            if p in OPENAI_COMPATIBLE:
                url, _env, model_env, default_model = OPENAI_COMPATIBLE[p]
                r = await c.post(
                    url,
                    headers={"Authorization": f"Bearer {key}"},
                    json={
                        "model": os.getenv(model_env, default_model),
                        "max_tokens": max_tokens,
                        "temperature": temperature,
                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                    },
                )
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"].strip()
            if p == "anthropic":
                r = await c.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                    json={
                        "model": os.getenv("ANTHROPIC_MODEL", "claude-3-5-haiku-latest"),
                        "max_tokens": max_tokens,
                        "temperature": min(1.0, temperature),
                        "system": system,
                        "messages": [{"role": "user", "content": user}],
                    },
                )
                r.raise_for_status()
                return r.json()["content"][0]["text"].strip()
            model = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
            r = await c.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                headers={"x-goog-api-key": key},
                json={
                    "systemInstruction": {"parts": [{"text": system}]},
                    "contents": [{"role": "user", "parts": [{"text": user}]}],
                    "generationConfig": {"maxOutputTokens": max_tokens, "temperature": temperature},
                },
            )
            r.raise_for_status()
            return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:  # noqa: BLE001 - any failure means "use the simulator"
        return None
