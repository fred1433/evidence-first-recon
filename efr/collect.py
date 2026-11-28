"""One collection = one immutable evidence packet."""
from __future__ import annotations

import hashlib
import platform
import re
from pathlib import Path

from . import __version__, packet, probe
from .contract import Observation
from .frameworks import REGISTRY, bbot_adapter, zap_adapter
from .scope import CAPS, PASSIVE_SOURCES, UPSTREAM_RESOLVER, GuardServers, ScopeGuard, utcnow

_TOKEN = re.compile(r"((?:[a-z0-9-]+-)?verification=)[^\s\"]+", re.I)
_RUA = re.compile(r"(ru[af]=mailto:)[^;\s\"]+", re.I)


def redact_dns(line: str) -> str:
    """Verification tokens and report mailboxes are not evidence of anything; they are withheld."""
    return _RUA.sub(r"\1[report mailbox withheld]", _TOKEN.sub(r"\1[token withheld]", line))


def _dns_obs(answers: list[dict]) -> list[dict]:
    out, seen = [], {}
    for a in answers:
        key = f"dns:{a['qname']}:{a['qtype']}"
        if key in seen:
            seen[key]["fields"]["repeats"] += 1
            continue
        joined = " ".join(a["answers"])
        weak = (a["qname"].startswith("_dmarc.") and "p=none" in joined.replace(" ", "")) or \
               (a["qtype"] == "TXT" and "v=spf1" in joined and "~all" in joined)
        lines = [redact_dns(l) for rr in a["answers"] for l in rr.split("\n")]
        if a["qtype"] == "TXT":
            lines = [l for l in lines if ("v=spf1" in l or "DMARC1" in l)] + \
                    ([f"(+{sum(1 for l in lines if not ('v=spf1' in l or 'DMARC1' in l))} other TXT records: verification tokens, withheld)"]
                     if any(not ("v=spf1" in l or "DMARC1" in l) for l in lines) else [])
        answer_count = sum(len(rr.split("\n")) for rr in a["answers"])
        extract = f"{a['qtype']} {a['qname']}  ->  {a['rcode']}, {answer_count} answer(s)"
        if lines:
            extract += "\n" + "\n".join(lines)
        elif a["authority"]:
            extract += "\n(no records of this type; authority section: SOA)"
        o = {"key": key, "kind": "dns.answer", "host": a["qname"].removeprefix("_dmarc."), "observed_at": a["at"],
             "source": "bbot", "upstream": f"resolver {UPSTREAM_RESOLVER}, captured by ScopeGuard",
             "request": f"{a['qtype']} {a['qname']}", "extract": extract,
             "fields": {"qname": a["qname"], "qtype": a["qtype"], "rcode": a["rcode"], "answer_count": answer_count,
                        "weak_policy": bool(weak), "ad_flag": a["ad_flag"], "repeats": 0},
             "sha256": a["wire_sha256"], "status": "observed" if answer_count else "nothing_found"}
        seen[key] = o
        out.append(o)
    return out


def _zap_obs(zap: dict, hosts) -> tuple[list[dict], dict]:
    out, url_to_key = [], {}
    if zap.get("status") != "observed":
        out.append({"key": "zap:status", "kind": "collection.status", "host": hosts[0], "observed_at": utcnow(),
                    "source": "zap", "upstream": "-", "request": "start ZAP", "extract": zap.get("why", "failed"),
                    "fields": {}, "sha256": hashlib.sha256(b"").hexdigest(), "status": "collection_failed"})
        return out, url_to_key
    ctx_done = set()
    for m in zap["messages"]:
        req_line = m["requestHeader"].split("\r\n", 1)[0]
        if not req_line.startswith("GET ") or str(m.get("type")) != "1" or m["responseHeader"].startswith("HTTP/1.0 0"):
            continue  # ZAP also lists site-tree nodes (type 0, never sent, no response); only proxied GETs are evidence
        url = req_line.split(" ")[1] if " " in req_line else ""
        host = url.split("/")[2].split(":")[0] if "//" in url else ""
        status_line, headers, cookies = zap_adapter.parse_headers(m["responseHeader"])
        body = m.get("responseBody", "") or ""
        facts = zap_adapter.page_facts(body, host)
        key = f"http:{url}"
        url_to_key[url] = key
        shown = "\n".join([status_line] + [f"{k}: {v[:160]}" for k, v in headers.items()])
        out.append({"key": key, "kind": "http.response", "host": host, "observed_at": utcnow(), "source": "zap",
                    "upstream": f"{host}:{'443' if url.startswith('https') else '80'}, via ScopeGuard",
                    "request": f"GET {url}", "extract": shown,
                    "fields": {"url": url, "status": int(status_line.split(" ")[1]) if len(status_line.split(" ")) > 1 else None,
                               "headers": dict(headers), "set_cookie": cookies, "body_bytes": len(body.encode()),
                               "cross_origin_scripts": facts["cross_origin_scripts"],
                               "cross_origin_script_hosts": facts["cross_origin_script_hosts"], "location": headers.get("location")},
                    "sha256": hashlib.sha256((m["responseHeader"] + body).encode()).hexdigest(), "status": "observed"})
        if url == f"https://{host}/" and host not in ctx_done:
            ctx_done.add(host)
            static = facts["forms"] == 0 and facts["password_inputs"] == 0 and cookies == 0
            out.append({"key": f"ctx:{host}", "kind": "http.page_context", "host": host, "observed_at": utcnow(),
                        "source": "zap", "upstream": f"{host}:443, via ScopeGuard", "request": f"GET {url} (body read by code)",
                        "extract": (f"forms: {facts['forms']}, password fields: {facts['password_inputs']}, "
                                    f"Set-Cookie headers: {cookies}, scripts from other origins: {facts['cross_origin_scripts']}"),
                        "fields": {"forms": facts["forms"], "password_inputs": facts["password_inputs"], "set_cookie": cookies,
                                   "static_public": static},
                        "sha256": hashlib.sha256(body.encode()).hexdigest(), "status": "observed"})
    return out, url_to_key


def collect(out_dir: Path, hosts: tuple) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    private = out_dir / "private"
    apex = hosts[0]
    guard = ScopeGuard(targets=tuple(hosts), policy_names=(f"_dmarc.{apex}",))
    started = utcnow()
    with GuardServers(guard) as s:
        bbot = bbot_adapter.run(guard, s.dns_port, s.http_port, private / "bbot", list(hosts))
        zap = zap_adapter.run(guard, s.http_port, private / "zap", list(hosts))
        probe_obs = probe.run(guard, s.http_port, list(hosts))
    finished = utcnow()

    raw_obs = _dns_obs([a for a in guard.dns_answers if a["phase"] == "bbot"])
    # what crt.sh answered BBOT, read from the guard's own log (status line of each relayed request)
    crt_status = [m.group(1) for e in guard.entries if e.phase == "bbot" and e.channel == "passive"
                  for m in [re.search(r"HTTP/1\.[01] (\d{3})", e.result)] if m]
    bbot["crt_http_errors"] = [c for c in crt_status if c != "200"]
    bbot["crt_http_statuses"] = crt_status
    crt_failed = "200" not in crt_status
    refused = guard.summary()["refused_distinct_names"]
    tried = refused.get("bbot/dns/under_domain", 0)
    lookups = sum(1 for e in guard.entries if e.phase == "bbot" and e.channel == "dns" and e.decision == "refused")
    raw_obs.append({
        "key": "ct:names", "kind": "ct.name_count", "host": apex, "observed_at": finished, "source": "bbot",
        "upstream": "crt.sh", "request": f"BBOT module crt: GET https://crt.sh/?q=%25.{apex}&output=json",
        "extract": (f"crt.sh answered BBOT with HTTP {', '.join(crt_status) or 'nothing'}; no names received" if crt_failed else
                    f"crt.sh answered BBOT with HTTP {', '.join(crt_status)}.\n"
                    f"BBOT then asked to resolve {tried} distinct names under {apex} ({lookups} DNS lookups).\n"
                    f"ScopeGuard refused every one: none was sent. Names withheld: they are client work."),
        "fields": {"names_bbot_tried_to_resolve": None if crt_failed else tried, "lookups_refused": lookups,
                   "crt_http_statuses": crt_status},
        "sha256": hashlib.sha256(f"{tried}:{lookups}".encode()).hexdigest(),
        "status": "collection_failed" if crt_failed else "observed"})
    bbot["ct_names_discovered"] = tried
    zobs, url_to_key = _zap_obs(zap, hosts)
    raw_obs += zobs + probe_obs

    key_to_id, observations = {}, []
    for i, o in enumerate(raw_obs, 1):
        oid = f"O{i}"
        key_to_id[o["key"]] = oid
        body = {k: v for k, v in o.items() if k != "key"}
        Observation(id=oid, **body)  # type check
        observations.append({"id": oid, **body})

    conclusions = []
    for prefix, items in (("B", bbot_adapter.conclusions(bbot, apex)),
                          ("Z", zap_adapter.conclusions(zap, url_to_key, hosts) if zap.get("status") == "observed" else [])):
        for i, c in enumerate(items, 1):
            keys = c.pop("evidence_keys")
            c["evidence"] = [key_to_id[k] for k in keys if k in key_to_id]
            conclusions.append({"id": f"{prefix}{i}", **c})

    body = {
        "schema": "efr.packet/1",
        "tool": {"efr": __version__, "python": platform.python_version()},
        "run": {"started_at": started, "finished_at": finished, "domain": apex, "hosts": list(hosts)},
        "scope": {"targets": list(hosts), "policy_names": [f"_dmarc.{apex}"], "passive_sources": list(PASSIVE_SOURCES),
                  "caps": CAPS, "rule": "nothing discovered becomes a target"},
        "frameworks": {
            "bbot": {**{k: REGISTRY["bbot"][k] for k in ("repo", "version", "mode")}, "returncode": bbot["returncode"],
                     "preset": bbot["preset_text"], "command": bbot["command"], "module_events": bbot["module_events"],
                     "ct_names_discovered": bbot["ct_names_discovered"], "crt_http_errors": bbot["crt_http_errors"],
                     "crt_http_statuses": crt_status},
            "zap": {**{k: REGISTRY["zap"][k] for k in ("repo", "version", "mode")}, "status": zap.get("status"),
                    "zap_version": zap.get("zap_version"), "mode_reported": zap.get("mode"),
                    "passive_rules_enabled": zap.get("passive_rules_enabled"), "fetches": zap.get("fetches", []),
                    "active_scans": zap.get("active_scans"), "spider_scans": zap.get("spider_scans")},
        },
        "observations": observations,
        "conclusions": conclusions,
        "network": {"summary": guard.summary(), "log": guard.log()},
    }
    pk = packet.seal(body)
    packet.write(pk, out_dir / "packet.json")
    return pk
