"""Side-by-side report, built only from the sealed packet and the stored model replies.

Deterministic: no clock, no network. `efr replay` rebuilds it and compares digests.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import analyze, packet, policy
from .frameworks import REGISTRY, Incompatible, check_combination
from .models import DEFAULT_MODELS

MODEL_LABELS = {
    "nvidia/nemotron-3-ultra-550b-a55b:free": "Nemotron 3 Ultra",
    "baidu/ernie-5.5-flash-preview:free": "ERNIE 5.5 Flash",
}


NOT_TESTED = [
    "MTA-STS and TLS-RPT records (their names are not on the scope list)",
    "ports other than 443 and 80 (no port scan)",
    "pages beyond the four fed URLs (no spider)",
    "anything an active scan or exploit probe would show (none was run)",
]


def slug(model: str) -> str:
    return model.replace("/", "_").replace(":", "-")


def analysis_path(run_dir: Path, framework: str, model: str) -> Path:
    return run_dir / "analyses" / f"{framework}__{slug(model)}.json"


def declared(models) -> list[dict]:
    out = []
    for fw in ("strix", "cairn", "astr"):
        try:
            check_combination(fw, models[0])
            msg = "accepted"
        except Incompatible as exc:
            msg = str(exc)
        e = REGISTRY[fw]
        out.append({"framework": fw, "name": e["name"], "repo": e["repo"], "version": e["version"],
                    "model_binding": e["model_binding"], "message": msg})
    return out


def limits(pk: dict, obs: dict, cons_by_fw: dict) -> dict:
    body = pk["body"]
    b, z = body["frameworks"]["bbot"], body["frameworks"]["zap"]
    bbot_events = sum(v for k, v in b["module_events"].items() if k not in ("SEED",))
    bbot_findings = len(cons_by_fw.get("bbot", []))
    from_ours = sum(1 for c in cons_by_fw.get("bbot", []) if c.rule_id == "efr_dnsposture")
    http_seen = sum(1 for o in obs.values() if o.kind == "http.response")
    above = [c for c in cons_by_fw.get("zap", []) if (ce := policy.ceiling(c, obs)) and
             policy.sev_rank(c.framework_severity) > policy.sev_rank(ce)]
    ct = next((o for o in obs.values() if o.kind == "ct.name_count"), None)
    return {
        "bbot": {
            "headline": "Strict scope keeps discovered names out of BBOT's report, not off the wire.",
            "detail": ((f"After crt.sh returned names, BBOT asked to resolve {ct.fields.get('names_bbot_tried_to_resolve')} distinct names "
                        f"under the domain ({ct.fields.get('lookups_refused')} DNS lookups), with strict scope and search distance 0. "
                        f"ScopeGuard refused every one, so none was sent. " if ct and ct.status == "observed" else
                        "crt.sh did not answer BBOT in this run, so the CT side could not be measured through BBOT. ")
                       + (f"Its built-in passive modules produced no finding: all {bbot_findings} BBOT findings came from "
                          f"efr_dnsposture, the module written for this prototype." if from_ours == bbot_findings else
                          f"{bbot_findings - from_ours} of {bbot_findings} BBOT findings came from built-in modules.")),
        },
        "zap": {
            "headline": "ZAP rates by rule, not by site, and sees only what it is fed.",
            "detail": (f"{len(above)} of {len(cons_by_fw.get('zap', []))} ZAP alerts carry a risk above the ceiling this prototype "
                       f"sets for a static page with no form, no login and no cookie. Without its spider, ZAP read "
                       f"{http_seen} responses and nothing behind them."),
            "above_ceiling": [c.id for c in above],
        },
    }


def build(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    manifest = json.loads((run_dir / "manifest.json").read_text())
    pk = packet.load(run_dir / "packet.json", manifest["packet_sha256"])
    obs = packet.observations(pk)
    cons_by_fw = {fw: packet.conclusions(pk, fw) for fw in manifest["frameworks"]}
    combos = []
    for fw in manifest["frameworks"]:
        for model in manifest["models"]:
            path = analysis_path(run_dir, fw, model)
            base = {"framework": fw, "model": model, "model_label": MODEL_LABELS.get(model, model)}
            if not path.exists():
                combos.append({**base, "state": manifest.get("skipped", {}).get(f"{fw}|{model}", "not run"), "items": {}})
                continue
            a = json.loads(path.read_text())
            if a["packet_sha256"] != manifest["packet_sha256"]:
                raise packet.PacketTampered(f"{path.name} was produced from another packet")
            result = analyze.check_reply(a["raw_reply"], cons_by_fw[fw], obs)
            call = a["call"]
            combos.append({**base, "state": "answered" if a["raw_reply"] else "failed",
                           "served_model": call.get("served_model"), "provider": call.get("provider"),
                           "seconds": call.get("seconds"), "cost_usd": call.get("cost_usd", 0),
                           "error": call.get("error") if not a["raw_reply"] else None,
                           "parsed": result["parsed"], "reply_failures": result["reply_failures"], "items": result["items"]})
    body = pk["body"]
    sources = {}
    for o in obs.values():
        sources.setdefault(o.upstream.split(",")[0], []).append(o.id)
    report = {
        "schema": "efr.report/1",
        "packet_sha256": pk["sha256"],
        "run": {**body["run"], "network": body["network"]["summary"]},
        "scope": body["scope"],
        "observations": [{k: v for k, v in o.__dict__.items() if k != "fields"} | {"fields": {k: v for k, v in o.fields.items() if k != "headers"}}
                         for o in obs.values()],
        "conclusions": {fw: [{"id": c.id, "rule_id": c.rule_id, "rule_name": c.rule_name, "topic": c.topic,
                              "topic_label": policy.topic(c.topic)["label"], "framework_severity": c.framework_severity,
                              "framework_confidence": c.framework_confidence, "hosts": list(c.hosts),
                              "evidence": list(c.evidence), "raw": c.raw, "ceiling": policy.ceiling(c, obs)}
                             for c in cs] for fw, cs in cons_by_fw.items()},
        "not_tested": NOT_TESTED,
        "uncovered_observations": [o.id for o in obs.values() if not any(o.id in c.evidence for cs in cons_by_fw.values() for c in cs)],
        "combos": combos,
        "network_log": body["network"]["log"],
        "frameworks": {fw: {**{k: REGISTRY[fw][k] for k in ("name", "repo", "version", "license", "role", "mode", "model_binding")},
                            "run": body["frameworks"][fw]} for fw in manifest["frameworks"]},
        "declared": declared(manifest["models"]),
        "limits": limits(pk, obs, cons_by_fw),
        "sources": sources,
        "models": {"requested": manifest["models"], "labels": {m: MODEL_LABELS.get(m, m) for m in manifest["models"]},
                   "availability": manifest.get("availability"), "calls": manifest.get("calls"),
                   "cost_usd": manifest.get("cost_usd"), "key_usage_delta_usd": manifest.get("key_usage_delta_usd")},
    }
    return report


def write(run_dir: Path, report: dict) -> str:
    (Path(run_dir) / "report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True) + "\n")
    sha = packet.digest(report)
    (Path(run_dir) / "report.sha256").write_text(sha + "\n")
    return sha
