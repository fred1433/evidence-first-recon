"""Model analysis of an evidence packet. The model reads; the code checks and labels."""
from __future__ import annotations

import json

from . import policy
from .contract import REASONS, Conclusion, Observation, parse_model_json, to_dict

SYSTEM = """You review conclusions produced by a security framework during a passive, external assessment.
You receive OBSERVATIONS (raw evidence captured on the wire, each with an id like O7) and CONCLUSIONS
(what the framework claims, each with an id like Z3). For every conclusion, decide whether the evidence
supports it, and how severe it is for this specific site as observed.

Rules:
- Cite evidence only by observation id. Never invent ids. Every decision must cite at least one
  observation, except "unknown" with reason "not_observed".
- decision: "keep" (the claim holds), "reject" (the evidence contradicts it or shows it is not an
  issue here), "unknown" (the evidence cannot settle it).
- severity: one of info, low, medium, high, critical for "keep"; "none" for "reject" and "unknown".
- reasons: one or two codes from this list, nothing else:
{reasons}
- uncertainty: low, medium or high.
- note: at most one short sentence in plain words. No numbers, no host names, no links, no CVE ids.

Reply with one JSON object and nothing else:
{{"interpretations": [{{"conclusion_id": "...", "decision": "...", "severity": "...", "reasons": ["..."],
"evidence": ["O1"], "uncertainty": "...", "note": "..."}}]}}"""

REASON_HELP = {
    "missing_header": "a cited HTTP response lacks the header the rule is about",
    "header_present": "a cited HTTP response carries the header the rule is about (keep if the rule flags its value, reject if the rule says it is missing)",
    "static_public_page": "the cited page context shows no form, no login field, no cookie",
    "record_absent": "a cited DNS answer has no record of the type in question",
    "weak_policy": "a cited DNS record has a monitoring-only policy",
    "served_cert_valid": "the certificate served now (cited) is valid",
    "served_cert_expired": "the certificate served now (cited) is expired",
    "historical_only": "the expired certificate is only in a log, not served",
    "measurement_failed": "the measurement that would settle it failed (cite it)",
    "attribution_insufficient": "nothing ties this host to the other service",
    "third_party_script": "the cited page loads scripts from another origin",
    "pattern_match_only": "the rule matched page text, no exposure is shown",
    "not_observed": "no observation covers it",
}


def _obs_for_prompt(o: Observation) -> dict:
    fields = {k: v for k, v in o.fields.items() if k not in ("headers",)}
    return {"id": o.id, "kind": o.kind, "host": o.host, "status": o.status, "request": o.request,
            "extract": o.extract, "fields": fields}


def _con_for_prompt(c: Conclusion) -> dict:
    return {"id": c.id, "rule": c.rule_name, "framework_severity": c.framework_severity,
            "framework_confidence": c.framework_confidence, "hosts": list(c.hosts),
            "evidence_named_by_framework": list(c.evidence), "framework_text": c.raw}


def build_messages(observations: dict[str, Observation], conclusions: list[Conclusion]) -> list[dict]:
    reasons = "\n".join(f"  {k}: {v}" for k, v in REASON_HELP.items())
    assert set(REASON_HELP) == set(REASONS)
    user = {"observations": [_obs_for_prompt(o) for o in observations.values()],
            "conclusions": [_con_for_prompt(c) for c in conclusions]}
    return [{"role": "system", "content": SYSTEM.format(reasons=reasons)},
            {"role": "user", "content": json.dumps(user, ensure_ascii=False, indent=1)}]


def check_reply(content: str | None, conclusions: list[Conclusion], observations: dict[str, Observation]) -> dict:
    """Deterministic: same reply + same packet always gives the same result (used by replay)."""
    if content is None:
        return {"parsed": False, "reply_failures": ["no reply"], "items": {}}
    try:
        payload = parse_model_json(content)
    except (ValueError, json.JSONDecodeError) as exc:
        return {"parsed": False, "reply_failures": [f"invalid JSON: {str(exc)[:80]}"], "items": {}}
    interps, reply_failures = policy.validate_interpretations(payload, conclusions, observations)
    by_c = {i.conclusion_id: i for i in interps}
    items = {}
    for c in conclusions:
        it = by_c.get(c.id)
        final = policy.final_decision(it, c, observations)
        rec = {"final": final}
        if it is not None:
            cited = [observations[e] for e in it.evidence if e in observations]
            rec["checked"] = {**to_dict(it), "note": "" if it.note_withheld else it.note,
                              "reason_texts": [policy.render_reason(r, cited, c) for r in it.reasons if r in REASONS]}
        items[c.id] = rec
    return {"parsed": True, "reply_failures": reply_failures, "items": items}


def analyse(client, model: str, observations, conclusions) -> dict:
    """One model call over one framework's conclusions. Raises nothing for model failure:
    a failed column is recorded as failed, never dropped or swapped."""
    from .models import ModelUnavailable, CallCapReached

    messages = build_messages(observations, conclusions)
    start = len(client.log)  # this call's attempts are the log entries added from here on
    try:
        call = client.chat(model, messages)
        content = call.pop("content")
    except (ModelUnavailable, CallCapReached) as exc:
        call, content = {"requested_model": model, "error": str(exc)}, None
    return {"call": call, "attempts": client.log[start:],
            "raw_reply": content, "result": check_reply(content, conclusions, observations)}
