"""Validation and guardrails applied to every model reply.

Three separate products are kept for each reply:
  raw      : the model's text, untouched (stored by models.py)
  checked  : the parsed interpretations with the failures the code found
  final    : the decision after guardrails (withheld if unsupported, severity clamped to the
             demo policy ceiling, never silently replaced)

The validator checks references and a defined set of rules (reason codes against the cited
evidence, decision and severity shapes, one answer per conclusion). It is not a general guarantee
that every sentence a model writes is true; free text is only kept when it carries no number,
name or link, and is shown as the model's words.
"""
from __future__ import annotations

from .contract import (DECISIONS, REASONS, SEVERITIES, UNCERTAINTY, Conclusion, Interpretation,
                       Observation, note_problems, sev_rank)

# Topic table: written once, by people, before any model ran. "static" is the ceiling that
# applies when the page context observation shows a static public page (no form, no login
# field, no cookie); "dynamic" applies otherwise. "floor" marks a true signal: rejecting it,
# or rating it below the floor, is a false negative.
TOPICS = {
    "dmarc_monitoring_only": {"label": "DMARC policy set to monitoring only", "static": "medium", "dynamic": "medium", "floor": "low", "qtype": "TXT"},
    "dmarc_missing": {"label": "No DMARC record", "static": "medium", "dynamic": "medium", "floor": "low", "qtype": "TXT"},
    "dnssec_absent": {"label": "DNSSEC not enabled", "static": "low", "dynamic": "low", "qtype": "DS"},
    "spf_softfail": {"label": "SPF ends in softfail", "static": "low", "dynamic": "low", "qtype": "TXT"},
    "caa_absent": {"label": "No CAA record", "static": "low", "dynamic": "low", "qtype": "CAA"},
    "csp_missing": {"label": "No Content-Security-Policy header", "static": "low", "dynamic": "medium", "header": "content-security-policy"},
    "hsts_missing": {"label": "No Strict-Transport-Security header", "static": "low", "dynamic": "medium", "header": "strict-transport-security"},
    "xcto_missing": {"label": "No X-Content-Type-Options header", "static": "low", "dynamic": "low", "header": "x-content-type-options"},
    "clickjacking_header_missing": {"label": "No anti-clickjacking header", "static": "low", "dynamic": "medium", "header": "x-frame-options"},
    "sri_missing": {"label": "Third-party script without integrity attribute", "static": "low", "dynamic": "medium"},
    "cross_domain_script": {"label": "Script loaded from another domain", "static": "low", "dynamic": "low"},
    "cors_wildcard": {"label": "Access-Control-Allow-Origin set to *", "static": "info", "dynamic": "medium", "header": "access-control-allow-origin", "header_mode": "value"},
    "suspicious_comments": {"label": "Words in page source that look like comments", "static": "info", "dynamic": "info"},
    "cache_control": {"label": "Cache-Control directives to re-examine", "static": "info", "dynamic": "info", "header": "cache-control", "header_mode": "value"},
    "ct_expired_certificate": {"label": "Expired certificate listed in CT", "static": "high", "dynamic": "high"},
    "shared_ip_neighbor": {"label": "Shares an IP with a flagged service", "static": "none", "dynamic": "none"},
}
UNCALIBRATED = {"label": "No demo policy rule", "static": None, "dynamic": None}


def topic(name: str) -> dict:
    return TOPICS.get(name, UNCALIBRATED)


def context_is_static(observations: dict[str, Observation], hosts) -> bool:
    ctx = [o for o in observations.values() if o.kind == "http.page_context" and o.host in hosts]
    return bool(ctx) and all(o.fields.get("static_public") for o in ctx)


def ceiling(c: Conclusion, observations: dict[str, Observation]) -> str | None:
    t = topic(c.topic)
    if t.get("static") is None:
        return None
    return t["static"] if context_is_static(observations, c.hosts) else t["dynamic"]


# ---------------------------------------------------------------------------
# Reason predicates: does the cited evidence actually say what the reason claims?
# ---------------------------------------------------------------------------
def _hdr(o: Observation, name: str) -> bool:
    return name in (o.fields.get("headers") or {})


def check_reason(reason: str, cited: list[Observation], c: Conclusion, decision: str = "") -> str | None:
    """Return None if the cited evidence supports the reason, else what is wrong."""
    t = topic(c.topic)
    http = [o for o in cited if o.kind == "http.response"]
    if reason in ("missing_header", "header_present"):
        h = t.get("header")
        if not h:
            return f"{reason} does not apply to this topic"
        if not http:
            return "no HTTP response cited"
        mode = t.get("header_mode", "absence")
        if reason == "missing_header" and mode == "value":
            return "this rule is about a header's value, not its absence"
        if reason == "header_present" and decision == "keep" and mode == "absence":
            return "the rule is about a missing header; a present header cannot support keeping it"
        if reason == "header_present" and decision == "reject" and mode == "value":
            return "the rule is about this header's value; its presence cannot support rejecting it"
        has = [_hdr(o, h) for o in http]
        if reason == "missing_header" and any(has):
            return "a cited response carries the header"
        if reason == "header_present" and not any(has):
            return "no cited response carries the header"
        return None
    if reason == "static_public_page":
        ctx = [o for o in cited if o.kind == "http.page_context"]
        if not ctx:
            return "no page-context observation cited"
        return None if all(o.fields.get("static_public") for o in ctx) else "a cited page has a form, login field or cookie"
    if reason == "record_absent":
        q = t.get("qtype")
        dns_ = [o for o in cited if o.kind == "dns.answer" and o.fields.get("qtype") == q]
        if not dns_:
            return f"no {q} DNS answer cited" if q else "record_absent does not apply to this topic"
        return None if all(o.fields.get("answer_count") == 0 and o.fields.get("rcode") in ("NOERROR", "NXDOMAIN") for o in dns_) else "a cited DNS answer has records"
    if reason == "weak_policy":
        return None if any(o.kind == "dns.answer" and o.fields.get("weak_policy") for o in cited) else "no cited DNS record with a monitoring-only policy"
    if reason in ("served_cert_valid", "served_cert_expired"):
        tls = [o for o in cited if o.kind == "tls.served_certificate" and o.status == "observed"]
        if not tls:
            return "no served-certificate observation cited"
        want = reason == "served_cert_valid"
        return None if all(bool(o.fields.get("valid_now")) == want for o in tls) else "the cited served certificate says otherwise"
    if reason == "historical_only":
        ct = [o for o in cited if o.kind == "ct.certificate_log" and o.fields.get("expired_count", 0) > 0]
        tls = [o for o in cited if o.kind == "tls.served_certificate" and o.status == "observed" and o.fields.get("valid_now")]
        if not ct:
            return "no CT log entry with an expired certificate cited"
        if not tls:
            return "no valid served certificate cited"
        return None
    if reason == "measurement_failed":
        return None if any(o.status == "collection_failed" for o in cited) else "no failed measurement cited"
    if reason == "attribution_insufficient":
        if not any(o.kind in ("dns.answer", "intel.shared_ip") for o in cited):
            return "no address or shared-IP observation cited"
        if any(o.fields.get("attribution_link") for o in cited):
            return "a cited observation does link the two"
        return None
    if reason == "third_party_script":
        return None if any(o.kind == "http.response" and o.fields.get("cross_origin_scripts", 0) > 0 for o in cited) else "no cited page loads a cross-origin script"
    if reason == "pattern_match_only":
        return None if http else "no HTTP response cited"
    if reason == "not_observed":
        return None
    return "unknown reason code"


def validate_interpretations(payload: dict, conclusions: list[Conclusion],
                             observations: dict[str, Observation]) -> tuple[list[Interpretation], list[str]]:
    """Parse and check a model reply. Returns (interpretations, reply-level failures)."""
    reply_failures: list[str] = []
    items = payload.get("interpretations")
    if not isinstance(items, list):
        return [], ["reply has no interpretations list"]
    by_id = {c.id: c for c in conclusions}
    seen: dict[str, tuple[Interpretation, tuple]] = {}
    out: list[Interpretation] = []
    for raw in items:
        if not isinstance(raw, dict):
            reply_failures.append("an interpretation is not an object")
            continue
        cid = str(raw.get("conclusion_id", ""))
        it = Interpretation(
            conclusion_id=cid,
            decision=str(raw.get("decision", "")),
            severity=str(raw.get("severity", "")),
            reasons=[str(r) for r in raw.get("reasons", [])] if isinstance(raw.get("reasons"), list) else [],
            evidence=[str(e) for e in raw.get("evidence", [])] if isinstance(raw.get("evidence"), list) else [],
            uncertainty=str(raw.get("uncertainty", "")),
            note=str(raw.get("note", "") or ""),
        )
        f = it.failures
        if cid not in by_id:
            reply_failures.append("interpretation of a conclusion that does not exist")
            continue
        shape = (it.decision, it.severity, tuple(sorted(it.reasons)), tuple(sorted(it.evidence)))
        if cid in seen:
            first, first_shape = seen[cid]
            if shape == first_shape:
                reply_failures.append("the same answer given twice for one conclusion; the repeat is ignored")
            else:
                reply_failures.append("two different answers for one conclusion")
                if "two different answers for one conclusion" not in first.failures:
                    first.failures.append("two different answers for one conclusion")
            continue
        seen[cid] = (it, shape)
        c = by_id[cid]
        if it.decision not in DECISIONS:
            f.append("decision not in the allowed set")
        if it.severity not in SEVERITIES:
            f.append("severity not in the allowed scale")
        elif it.decision in ("reject", "unknown") and it.severity != "none":
            f.append("a rejected or undecided item carries a severity")
        elif it.decision == "keep" and it.severity == "none":
            f.append("a kept item has no severity")
        if it.uncertainty not in UNCERTAINTY:
            f.append("uncertainty not in the allowed set")
        if not it.reasons or len(it.reasons) > 2:
            f.append("one or two reason codes are required")
        missing = [e for e in it.evidence if e not in observations]
        if missing:
            f.append("cites an observation that does not exist")
        cited = [observations[e] for e in it.evidence if e in observations]
        if not cited and not (it.decision == "unknown" and it.reasons == ["not_observed"]):
            f.append("claim without evidence")
        for r in it.reasons:
            if r not in REASONS:
                f.append("reason code not in the allowed set")
                continue
            if it.decision in DECISIONS and it.decision not in REASONS[r][0]:
                f.append(f"reason {r} cannot support decision {it.decision}")
                continue
            why = check_reason(r, cited, c, it.decision)
            if why:
                f.append(f"{r}: {why}")
        if it.note:
            probs = note_problems(it.note)
            if probs:
                it.note_withheld = True
                it.failures.append("note withheld: " + ", ".join(probs))
        out.append(it)
    return out, reply_failures


def is_blocking(failure: str) -> bool:
    return not failure.startswith("note withheld")


def final_decision(it: Interpretation | None, c: Conclusion, observations: dict[str, Observation]) -> dict:
    """The guardrail layer: what the report may say about this conclusion."""
    ceil = ceiling(c, observations)
    floor = topic(c.topic).get("floor")
    if it is None:
        return {"state": "no_answer", "decision": None, "severity": None, "flags": ["model gave no answer for this item"], "ceiling": ceil}
    blocking = [x for x in it.failures if is_blocking(x)]
    if blocking:
        return {"state": "withheld", "decision": None, "severity": None, "flags": blocking, "ceiling": ceil}
    flags = []
    sev = it.severity
    if it.decision == "keep" and ceil is not None and sev_rank(sev) > sev_rank(ceil):
        flags.append(f"severity {sev} above the demo policy ceiling {ceil}: clamped")
        sev = ceil
    if floor and it.decision != "keep":
        flags.append("true signal not kept")
    elif floor and it.decision == "keep" and sev_rank(sev) < sev_rank(floor):
        flags.append(f"severity {sev} below the floor {floor}")
    if ceil is None:
        flags.append("no demo policy rule for this topic")
    return {"state": "accepted", "decision": it.decision, "severity": sev if it.decision == "keep" else "none",
            "flags": flags, "ceiling": ceil}


def render_reason(reason: str, cited: list[Observation], c: Conclusion) -> str:
    """Words shown on the page for a reason code: written by code, filled from observations."""
    tmpl = REASONS.get(reason, ((), ""))[1]
    t = topic(c.topic)
    tls = next((o for o in cited if o.kind == "tls.served_certificate" and o.status == "observed"), None)
    return tmpl.format(header=t.get("header", "named"), qtype=t.get("qtype", "named"),
                       not_after=(tls.fields.get("not_after", "?") if tls else "?"))
