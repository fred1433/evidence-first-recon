"""OpenRouter access, restricted to explicitly named free models.

Refuses any id without the ':free' suffix and the 'openrouter/free' router; pins
provider.max_price to 0; caps calls and retries per process; records requested model,
served model, usage and cost of every call. The key is read from the environment only.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone

import httpx

API = "https://openrouter.ai/api/v1"
MAX_CALLS = 60          # per process
MAX_RETRIES = 3         # per call, on 429 / 5xx / empty reply
TIMEOUT = 240

DEFAULT_MODELS = ("nvidia/nemotron-3-ultra-550b-a55b:free", "baidu/ernie-5.5-flash-preview:free")


class ModelRefused(Exception):
    pass


class ModelUnavailable(Exception):
    pass


class CallCapReached(Exception):
    pass


def check_model_id(model: str) -> None:
    if not model or model.strip() != model:
        raise ModelRefused("empty or padded model id")
    if model.startswith("openrouter/") or model in ("openrouter/free", "openrouter/auto"):
        raise ModelRefused(f"{model}: routers pick a model for you; name one explicitly")
    if not model.endswith(":free"):
        raise ModelRefused(f"{model}: only ids ending in ':free' are allowed (no spending)")


class OpenRouter:
    def __init__(self, key: str | None = None, transport: httpx.BaseTransport | None = None):
        self.key = key if key is not None else os.environ.get("OPENROUTER_API_KEY", "")
        self.calls = 0
        self.log: list[dict] = []
        self._client = httpx.Client(timeout=TIMEOUT, transport=transport, trust_env=False)

    def _headers(self):
        if not self.key:
            raise ModelUnavailable("OPENROUTER_API_KEY is not set")
        return {"Authorization": f"Bearer {self.key}", "X-Title": "evidence-first-recon"}

    def key_usage(self) -> float | None:
        r = self._client.get(f"{API}/key", headers=self._headers())
        r.raise_for_status()
        return r.json()["data"].get("usage")

    def available(self, models) -> dict[str, dict]:
        """Which of these ids are listed now with a zero price."""
        r = self._client.get(f"{API}/models", headers=self._headers())
        r.raise_for_status()
        listed = {m["id"]: m for m in r.json()["data"]}
        out = {}
        for m in models:
            check_model_id(m)
            info = listed.get(m)
            if not info:
                out[m] = {"available": False, "why": "not listed by OpenRouter now"}
                continue
            p = info.get("pricing", {})
            free = all(str(p.get(k, "0")) in ("0", "0.0") for k in ("prompt", "completion", "request"))
            out[m] = {"available": free, "why": "listed, price 0" if free else "listed with a non-zero price"}
        return out

    def chat(self, model: str, messages: list[dict], max_tokens: int = 6000, temperature: float = 0.2) -> dict:
        check_model_id(model)
        body = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "provider": {"max_price": {"prompt": 0, "completion": 0, "request": 0}, "allow_fallbacks": True},
            "usage": {"include": True},
        }
        last_err = None
        for attempt in range(1, MAX_RETRIES + 1):
            if self.calls >= MAX_CALLS:
                raise CallCapReached(f"call cap of {MAX_CALLS} reached")
            self.calls += 1
            t0 = time.time()
            started = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                r = self._client.post(f"{API}/chat/completions", headers=self._headers(), json=body)
                elapsed = round(time.time() - t0, 1)
                data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            except (httpx.HTTPError, ValueError) as exc:
                elapsed, data, r = round(time.time() - t0, 1), {}, None
                last_err = f"{type(exc).__name__}"
            status = r.status_code if r is not None else None
            content = ""
            if data.get("choices"):
                content = (data["choices"][0].get("message") or {}).get("content") or ""
            rec = {
                "requested_model": model, "served_model": data.get("model"), "provider": data.get("provider"),
                "generation_id": data.get("id"), "http_status": status, "attempt": attempt,
                "started_at": started, "seconds": elapsed, "usage": data.get("usage"),
                "cost_usd": (data.get("usage") or {}).get("cost", 0) or 0,
                "error": (data.get("error") or {}).get("message") if isinstance(data.get("error"), dict) else last_err,
            }
            self.log.append(rec)
            if status == 200 and content.strip():
                return {**rec, "content": content, "content_sha256": hashlib.sha256(content.encode()).hexdigest()}
            last_err = rec["error"] or f"HTTP {status}, empty reply"
            if status in (400, 401, 402, 403, 404):
                break
            time.sleep(min(30, 4 * attempt * attempt))
        raise ModelUnavailable(f"{model}: {last_err}")
