"""Framework registry and the compatibility check that runs before anything executes.

Framework and model are independent because no framework here talks to a model: a
framework produces an evidence packet, and a supported OpenRouter model reads that packet. A framework that
embeds its own model loop (Strix, Cairn) cannot be split that way; the registry says so
and the combination is refused before execution, never swapped for something else.
"""
from __future__ import annotations

from ..models import check_model_id


class Incompatible(Exception):
    pass


REGISTRY = {
    "bbot": {
        "name": "BBOT",
        "repo": "https://github.com/blacklanternsecurity/bbot",
        "version": "3.1.0",
        "license": "AGPL-3.0",
        "runs": True,
        "role": "DNS and certificate-transparency posture of the listed hosts",
        "mode": "three passive modules (crt, dnscaa, efr_dnsposture), strict scope, no brute force, no recursion, no expansion",
        "model_binding": "none: BBOT emits events, it does not call a model",
    },
    "zap": {
        "name": "ZAP",
        "repo": "https://github.com/zaproxy/zaproxy",
        "version": "2.17.0",
        "license": "Apache-2.0",
        "runs": True,
        "role": "HTTP response posture of the listed hosts",
        "mode": "Safe mode, passive scan rules only, fed four fixed URLs by a bounded client; no spider, no active scan",
        "model_binding": "none: ZAP emits alerts, it does not call a model",
    },
    "strix": {
        "name": "Strix",
        "repo": "https://github.com/usestrix/strix",
        "version": "v1.7.1 (repository read, not installed)",
        "license": "Apache-2.0",
        "runs": False,
        "model_binding": "its own agent loop; takes STRIX_LLM, e.g. openrouter/<model>, through LiteLLM",
        "refusal": ("Strix is an autonomous agent that runs code, exploits and validates findings with "
                    "proofs of concept; this prototype's execution policy allows passive discovery and non-invasive "
                    "HTTP/TLS checks only. Refused before execution, by that policy."),
    },
    "cairn": {
        "name": "Cairn",
        "repo": "https://github.com/oritera/Cairn",
        "version": "v0.2.1 (repository read, not installed)",
        "license": "AGPL-3.0",
        "runs": False,
        "model_binding": ("its model is chosen inside a worker CLI (Claude Code, Codex or Pi) configured in "
                          "dispatch.yaml, not passed as a model id"),
        "refusal": ("Cairn takes its model through a worker CLI (Claude Code, Codex or Pi) and that worker's "
                    "endpoint settings, not through a model parameter, and its agents pursue a goal such as a shell. "
                    "Whether a worker reaches a given OpenRouter model is not verified here, so the pairing is "
                    "declared unverified and refused before execution instead of guessed."),
    },
    "astr": {
        "name": "ASTR",
        "repo": None,
        "version": None,
        "runs": False,
        "model_binding": "unknown",
        "refusal": "Repository not identified under this name. Nothing was substituted.",
    },
}


def check_combination(framework: str, model: str) -> dict:
    """Decide before execution. Returns the registry entry or raises Incompatible."""
    fw = REGISTRY.get(framework.lower())
    if fw is None:
        raise Incompatible(f"{framework}: not in the registry ({', '.join(REGISTRY)})")
    if not fw["runs"]:
        raise Incompatible(f"{fw['name']} + {model}: {fw['refusal']}")
    check_model_id(model)
    return fw
