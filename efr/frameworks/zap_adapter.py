"""ZAP adapter: ZAP 2.17.0 as a passive analyser only.

ZAP starts as a local daemon in Safe mode, with -silent (no update checks), its upstream
chained to the ScopeGuard proxy. A bounded client sends it four fixed GET requests, follows
no redirect and loads no sub-resource. ZAP's passive rules read those responses; no spider
and no active scan is ever started, and the adapter records ZAP's own scan lists to show it.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..scope import ScopeGuard

ROOT = Path(__file__).resolve().parents[2]
ZAP_JAR = Path(os.environ.get("EFR_ZAP_JAR", ROOT / ".tools" / "ZAP_2.17.0" / "zap-2.17.0.jar"))
JAVA = os.environ.get("EFR_JAVA", shutil.which("java") or "java")
USER_AGENT = "evidence-first-recon/0.1 (passive posture check of a domain we own)"


def feed_urls(hosts) -> list[str]:
    apex = hosts[0]
    return [f"https://{h}/" for h in hosts] + [f"https://{apex}/.well-known/security.txt", f"http://{apex}/"]


PLUGIN_TOPICS = {
    "10038": "csp_missing", "10035": "hsts_missing", "10021": "xcto_missing", "10020": "clickjacking_header_missing",
    "90003": "sri_missing", "10017": "cross_domain_script", "10098": "cors_wildcard",
    "10027": "suspicious_comments", "10015": "cache_control",
}
RISK = {"Informational": "info", "Low": "low", "Medium": "medium", "High": "high"}


def _java() -> str:
    for cand in (os.environ.get("EFR_JAVA"), "/opt/homebrew/opt/openjdk@17/bin/java", "/opt/homebrew/opt/openjdk/bin/java", JAVA):
        if cand and Path(cand).exists():
            return cand
    return JAVA


def run(guard: ScopeGuard, http_port: int, private_dir: Path, hosts) -> dict:
    guard.phase = "zap"
    private_dir.mkdir(parents=True, exist_ok=True)
    if not ZAP_JAR.exists():
        return {"status": "collection_failed", "why": f"ZAP jar not found at {ZAP_JAR} (run ./setup.sh)", "messages": [], "alerts": []}
    key = secrets.token_hex(16)
    port = 18100 + secrets.randbelow(800)
    home = private_dir / "zap-home"
    cmd = [_java(), "-Xmx1g", "-jar", str(ZAP_JAR), "-daemon", "-silent", "-host", "127.0.0.1", "-port", str(port),
           "-dir", str(home), "-config", f"api.key={key}", "-config", "api.addrs.addr.name=127.0.0.1",
           "-config", "api.addrs.addr.regex=false",
           "-config", "network.connection.httpProxy.enabled=true",
           "-config", "network.connection.httpProxy.host=127.0.0.1",
           "-config", f"network.connection.httpProxy.port={http_port}"]
    log = open(private_dir / "zap.log", "w")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    api_client = httpx.Client(timeout=30, trust_env=False)

    def api(path, **params):
        params["apikey"] = key
        return api_client.get(base + path, params=params).json()

    result = {"status": "observed", "fetches": []}
    try:
        version = None
        for _ in range(180):
            try:
                version = api("/JSON/core/view/version/")["version"]
                break
            except Exception:
                time.sleep(1)
        if not version:
            return {"status": "collection_failed", "why": "ZAP daemon did not start", "messages": [], "alerts": []}
        api("/JSON/core/action/setMode/", mode="safe")
        result["zap_version"] = version
        result["mode"] = api("/JSON/core/view/mode/")["mode"]
        result["passive_rules_enabled"] = sum(1 for s in api("/JSON/pscan/view/scanners/")["scanners"] if s.get("enabled") == "true")
        with httpx.Client(proxy=f"http://127.0.0.1:{port}", verify=False, follow_redirects=False, timeout=30,
                          trust_env=False, headers={"User-Agent": USER_AGENT}) as c:
            for u in feed_urls(hosts):
                try:
                    r = c.get(u)
                    result["fetches"].append({"url": u, "status": r.status_code})
                except httpx.HTTPError as exc:
                    result["fetches"].append({"url": u, "status": None, "error": type(exc).__name__})
        for _ in range(120):
            if api("/JSON/pscan/view/recordsToScan/").get("recordsToScan") == "0":
                break
            time.sleep(1)
        result["alerts"] = api("/JSON/core/view/alerts/", baseurl="", start="0", count="500")["alerts"]
        result["messages"] = api("/JSON/core/view/messages/", baseurl="", start="0", count="50")["messages"]
        result["active_scans"] = len(api("/JSON/ascan/view/scans/")["scans"])
        result["spider_scans"] = len(api("/JSON/spider/view/scans/")["scans"])
    finally:
        try:
            api("/JSON/core/action/shutdown/")
        except Exception:
            pass
        try:
            proc.wait(60)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        api_client.close()
    return result


_SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


def page_facts(body: str, host: str) -> dict:
    srcs = _SCRIPT_SRC.findall(body)
    other = sorted({urlparse(s).netloc for s in srcs if urlparse(s).netloc and urlparse(s).netloc != host})
    return {
        "forms": len(re.findall(r"<form\b", body, re.I)),
        "password_inputs": len(re.findall(r"type=[\"']?password", body, re.I)),
        "cross_origin_scripts": sum(1 for s in srcs if urlparse(s).netloc and urlparse(s).netloc != host),
        "cross_origin_script_hosts": other,
    }


def parse_headers(raw: str) -> tuple[str, "OrderedDict[str, str]", int]:
    lines = [l for l in raw.replace("\r\n", "\n").split("\n") if l.strip()]
    status_line = lines[0] if lines else ""
    headers: "OrderedDict[str, str]" = OrderedDict()
    cookies = 0
    for l in lines[1:]:
        if ":" not in l:
            continue
        k, v = l.split(":", 1)
        k = k.strip().lower()
        if k == "set-cookie":
            cookies += 1
        headers[k] = (headers[k] + ", " if k in headers else "") + v.strip()
    return status_line, headers, cookies


def conclusions(result: dict, url_to_key: dict, hosts) -> list[dict]:
    """Group ZAP alerts by rule: one conclusion per rule, every URL it fired on as evidence."""
    groups: "OrderedDict[str, dict]" = OrderedDict()
    for a in result.get("alerts", []):
        g = groups.setdefault(a["pluginId"], {"alert": a, "urls": [], "instances": 0, "evidence": []})
        g["instances"] += 1
        if a["url"] not in g["urls"]:
            g["urls"].append(a["url"])
        if a.get("evidence") and a["evidence"] not in g["evidence"]:
            g["evidence"].append(a["evidence"])
    out = []
    for pid, g in groups.items():
        a = g["alert"]
        hs = sorted({urlparse(u).hostname for u in g["urls"]}, key=lambda h: list(hosts).index(h) if h in hosts else 9)
        keys = [url_to_key[u] for u in g["urls"] if u in url_to_key] + [f"ctx:{h}" for h in hs]
        ev = "; ".join(e[:90] for e in g["evidence"][:2])
        out.append({
            "framework": "zap", "rule_id": f"zap-{pid}", "rule_name": a["alert"],
            "topic": PLUGIN_TOPICS.get(pid, "uncalibrated"), "framework_severity": RISK.get(a["risk"], "info"),
            "framework_confidence": a.get("confidence", "").lower(), "hosts": hs, "evidence_keys": keys,
            "raw": (f"ZAP alert {pid} \"{a['alert']}\", risk {a['risk']}, confidence {a.get('confidence')}, "
                    f"{g['instances']} instance(s) on {len(g['urls'])} URL(s)." + (f" Evidence: {ev}" if ev else "")),
        })
    return out
