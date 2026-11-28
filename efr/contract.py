"""The three-level contract: observation, framework conclusion, model interpretation.

The level of a statement is decided by the Python type that carries it, never by the model.
An Observation is built only by collector code from bytes seen on the wire (or from a test
fixture, which says so). A Conclusion is built only by a framework adapter from the framework's
own output. An Interpretation is the only thing a model can produce, and it is accepted only
after `validate_interpretations` has checked every reference against the evidence packet.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field

SEVERITIES = ["none", "info", "low", "medium", "high", "critical"]
DECISIONS = ["keep", "reject", "unknown"]
UNCERTAINTY = ["low", "medium", "high"]
STATUSES = ["observed", "nothing_found", "not_tested", "collection_failed"]

OBS_KINDS = {
    "dns.answer", "tls.served_certificate", "http.response", "http.page_context",
    "ct.certificate_log", "ct.name_count", "intel.shared_ip", "collection.status",
}


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass(frozen=True)
class Observation:
    id: str
    kind: str
    host: str
    observed_at: str
    source: str          # who captured it: "bbot", "zap", "efr-probe", "fixture"
    upstream: str        # where the bytes came from: a resolver, crt.sh, host:443 ...
    request: str         # what was asked
    extract: str         # raw excerpt, shown verbatim (monospace on the page)
    fields: dict         # structured values computed by code, used by validators
    sha256: str          # digest of the raw bytes the extract comes from
    status: str = "observed"

    def __post_init__(self):
        if self.kind not in OBS_KINDS:
            raise ValueError(f"unknown observation kind {self.kind}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status}")


@dataclass(frozen=True)
class Conclusion:
    id: str
    framework: str       # "bbot" | "zap" | "fixture"
    rule_id: str         # module name or plugin id
    rule_name: str
    topic: str           # policy key, mapped by adapter code from rule_id
    framework_severity: str
    framework_confidence: str
    hosts: tuple
    evidence: tuple      # observation ids chosen by the adapter, not by a model
    raw: str             # the framework's own words


REASONS = {
    # reason code: (decisions it can support, what the code writes when it is shown)
    "missing_header": (("keep",), "The cited response has no {header} header."),
    "header_present": (("keep", "reject"), "The cited response carries the {header} header."),
    "static_public_page": (("keep", "reject"), "The cited page has no form, no login field and sets no cookie."),
    "record_absent": (("keep",), "The cited DNS answer has no {qtype} record."),
    "weak_policy": (("keep",), "The cited DNS record asks receivers for monitoring only."),
    "served_cert_valid": (("reject",), "The certificate served now is valid until {not_after}."),
    "served_cert_expired": (("keep",), "The certificate served now expired on {not_after}."),
    "historical_only": (("reject",), "The expired certificate exists only in the CT log; it is not the one served."),
    "measurement_failed": (("unknown",), "The measurement that would settle this failed."),
    "attribution_insufficient": (("reject", "unknown"), "Nothing cited ties this host to the other service."),
    "third_party_script": (("keep",), "The cited page loads scripts from another origin."),
    "pattern_match_only": (("reject",), "The rule matched a word in page text; no exposure is shown."),
    "not_observed": (("unknown",), "No observation in the packet covers this."),
}


@dataclass
class Interpretation:
    conclusion_id: str
    decision: str
    severity: str
    reasons: list
    evidence: list
    uncertainty: str
    note: str = ""
    # set by code only
    failures: list = field(default_factory=list)
    note_withheld: bool = False


NOTE_MAX = 240
_DIGIT = re.compile(r"\d")
_HOSTLIKE = re.compile(r"\b[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}\b", re.I)
_CVE = re.compile(r"\bcve\b", re.I)
# Acronyms of the trade may stay; any other capitalised word after the first one of a sentence is
# treated as a proper name (a vendor, a person, a product) and withholds the note.
ACRONYMS = {"CSP", "HSTS", "DNS", "TLS", "DMARC", "SPF", "CAA", "DNSSEC", "DS", "HTTP", "HTTPS", "CORS", "SRI",
            "CT", "IP", "JSON", "HTML", "URL", "TXT", "MX", "CA", "JS", "XSS", "MTA-STS"}
_WORD = re.compile(r"[A-Za-z][A-Za-z-]*")


def _proper_names(note: str) -> list[str]:
    names = []
    for sentence in re.split(r"(?<=[.!?;:])\s+", note.strip()):
        words = _WORD.findall(sentence)
        for w in words[1:]:
            if w[0].isupper() and w.strip("-") not in ACRONYMS:
                names.append(w)
    return names


def note_problems(note: str) -> list[str]:
    """A model's free text may stay on the page only if it carries no number, name or link."""
    probs = []
    if len(note) > NOTE_MAX:
        probs.append("note too long")
    if _DIGIT.search(note):
        probs.append("note contains a number")
    if _HOSTLIKE.search(note):
        probs.append("note contains a host name or link")
    if _CVE.search(note):
        probs.append("note cites a CVE")
    if _proper_names(note):
        probs.append("note contains a name")
    return probs


def parse_model_json(text: str) -> dict:
    """Extract the first JSON object from a model reply. Raises ValueError if none."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    if fence:
        text = fence.group(1)
    start = text.find("{")
    if start < 0:
        raise ValueError("no JSON object in reply")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return json.loads(text[start:i + 1])
    raise ValueError("unterminated JSON object in reply")


def to_dict(obj) -> dict:
    return asdict(obj)
