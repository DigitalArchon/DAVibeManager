"""What a model can do: vision, reasoning (and which efforts), tool calls, limits; and what it costs.

NanoGPT reports this in its detailed model list (GET /models?detailed=true). Private Mode
models (private/kimi-k3) are not in that list, so they are matched to their public
counterpart by name (moonshotai/kimi-k3, TEE/kimi-k3). Other OpenAI-compatible providers
report nothing, so their capabilities are unknown unless the technician sets an override."""

from __future__ import annotations

import re

import httpx

from ..netpolicy import check_key, check_url
from .client import reading_options
from .errors import error_words
from .secure_http import loads, without_fingerprints

EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"]


def norm_id(model_id: str) -> str:
    """A model id without its provider prefix, dots and underscores as dashes: NanoGPT names the
    same model glm-5.3 in one list and glm-5-3 in another. A :thinking suffix stays: that is
    another model."""
    return re.sub(r"[._]", "-", model_id.split("/")[-1].lower())


_norm = norm_id


def _count(value) -> int | float | None:
    """A token count as the listing gives it, or None for anything that isn't a number ("32k", a list)."""
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def parse(items: list[dict]) -> dict[str, dict]:
    """What each listed model can do, by its id. An entry that isn't a model (no id, or not an object at all) is
    left out, and a field that isn't what it should be reads as not said: until Nov 2026 one such entry took the
    whole list down with Python's own error ("KeyError: 'id'"), and a context size given as text failed later,
    where a request's max_tokens was held to it (DA Private Coder's parse skipped them already)."""
    out = {}
    for m in items if isinstance(items, list) else []:
        if not isinstance(m, dict) or not isinstance(m.get("id"), str) or not m["id"]:
            continue
        caps = _dict(m.get("capabilities"))
        efforts = m.get("reasoning_efforts")
        out[m["id"]] = {
            "vision": bool(caps.get("vision")),
            "reasoning": bool(caps.get("reasoning")),
            "efforts": [e for e in (efforts if isinstance(efforts, list) else []) if isinstance(e, str) and e in EFFORTS],
            "tools": bool(caps.get("tool_calling")),
            "context": _count(m.get("context_length")),
            "max_output": _count(m.get("max_output_tokens")),
            "pricing": _pricing(m.get("pricing")),
            "included": bool(_dict(m.get("subscription")).get("included")),
        }
    return out


def _pricing(p) -> dict | None:
    """USD per million tokens: input, output, cache reads and writes (NanoGPT lists the cache's per 1k)."""
    if not isinstance(p, dict) or str(p.get("currency", "USD")).upper() != "USD":
        return None

    def num(v) -> float | None:
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else None
    inp, out = num(p.get("prompt")), num(p.get("completion"))
    if inp is None or out is None or p.get("unit", "per_million_tokens") != "per_million_tokens":
        return None
    read, write = num(p.get("cacheReadInputPer1kTokens")), num(p.get("cacheWriteInputPer1kTokens"))
    return {"input": inp, "output": out, "cache_read": inp if read is None else read * 1000,
            "cache_write": inp if write is None else write * 1000}


def cost(caps: dict | None, usage: dict) -> float | None:
    """What these tokens cost at the model's listed prices (None: its prices aren't known)."""
    price = (caps or {}).get("pricing")
    if not price:
        return None
    return sum(usage.get(k, 0) * price[k] for k in ("input", "output", "cache_read", "cache_write")) / 1_000_000


async def fetch_nanogpt(base_url: str, api_key: str | None, http: httpx.AsyncClient | None = None) -> dict[str, dict]:
    check_url(base_url, "The provider's base URL")          # the key goes with it
    check_key(api_key, "NanoGPT")                           # and only one a header can carry
    # as every client built for a provider's address: a local one is reached directly, and its answer read
    # only so far (llm/client.py reading_options)
    client = http or without_fingerprints(httpx.AsyncClient(timeout=30, **reading_options(base_url)))
    try:
        r = await client.get(base_url.rstrip("/") + "/models", params={"detailed": "true"},
                             headers={"Authorization": f"Bearer {api_key}"} if api_key else {})
        r.raise_for_status()
        data = loads(r.content)
        return parse((data.get("data") if isinstance(data, dict) else None) or [])
    finally:
        if http is None:
            await client.aclose()


def lookup(caps: dict[str, dict], model_id: str) -> dict | None:
    """Capabilities of `model_id`; a private/ model borrows those of its public twin."""
    if model_id in caps:
        return caps[model_id]
    n = _norm(model_id)
    twins = [mid for mid in caps if _norm(mid) == n]
    twins.sort(key=lambda mid: (not mid.startswith("TEE/"), mid))     # the enclave build first
    return caps[twins[0]] if twins else None


# How providers say a request didn't fit (OpenAI/vLLM, Anthropic, Gemini, llama.cpp, generic).
_OVERFLOW = re.compile(r"context[_ ]length[_ ]exceeded|maximum context length|context (?:window|size|length) "
                       r"(?:exceeded|is exceeded|limit)|exceeds? (?:the )?(?:available |model'?s? )?context|prompt is too long|"
                       r"too many (?:input )?tokens|input token count .* exceeds|reduce the length of (?:the )?(?:messages|prompt)",
                       re.I)
_LIMIT = [re.compile(p, re.I) for p in (
    r"maximum context length is (\d+)",                 # OpenAI, vLLM
    r"\d+ tokens > (\d+) maximum",                      # Anthropic
    r"maximum number of tokens allowed \((\d+)\)",      # Gemini
    r"context (?:window|size|length)(?: limit)? (?:of|is) (\d+)",
    r"n_ctx(?:_slot)?\s*[=:]\s*(\d+)",                  # llama.cpp
)]


def overflow(err: Exception | str) -> tuple[bool, int | None]:
    """Whether a provider error says the request was too long for the model's context window,
    and the window size when the message names it (error_words: the text and the body it came with)."""
    text = error_words(err)
    if not _OVERFLOW.search(text):
        return False, None
    for pat in _LIMIT:
        m = pat.search(text)
        if m and int(m.group(1)) >= 1024:
            return True, int(m.group(1))
    return True, None
