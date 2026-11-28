"""BBOT adapter: runs BBOT 3.1.0 with the frozen preset, every packet through the ScopeGuard."""
from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

from ..scope import ScopeGuard

HERE = Path(__file__).resolve().parent
PRESET = HERE / "bbot_preset.yml"

FINDING_TOPICS = {
    "DMARC policy is monitoring only (p=none)": ("dmarc_monitoring_only", "dns:_dmarc.{h}:TXT"),
    "DMARC record missing": ("dmarc_missing", "dns:_dmarc.{h}:TXT"),
    "DNSSEC not enabled (no DS record)": ("dnssec_absent", "dns:{h}:DS"),
    "SPF ends in softfail (~all)": ("spf_softfail", "dns:{h}:TXT"),
    "No CAA record": ("caa_absent", "dns:{h}:CAA"),
}


def _bbot_bin() -> str:
    return str(Path(sys.executable).with_name("bbot"))


def _skip_core_deps(home: Path) -> None:
    """BBOT's core-dependency installer wants sudo to add 7z and OpenSSL headers, which none of
    the three modules uses. Its own cache marker tells it the step is done."""
    import mmh3
    import orjson
    from bbot.core.helpers.depsinstaller.installer import DepsInstaller

    (home / "cache").mkdir(parents=True, exist_ok=True)
    h = str(mmh3.hash(orjson.dumps(DepsInstaller.CORE_DEPS, option=orjson.OPT_SORT_KEYS)))
    (home / "cache" / h).touch()


def run(guard: ScopeGuard, dns_port: int, http_port: int, private_dir: Path, targets) -> dict:
    guard.phase = "bbot"
    private_dir.mkdir(parents=True, exist_ok=True)
    preset = yaml.safe_load(PRESET.read_text())
    preset["module_dirs"] = [str(HERE / "bbot_modules")]
    home = private_dir / "bbot-home"
    _skip_core_deps(home)
    preset["config"]["home"] = str(home)
    preset["config"]["dns"]["nameservers"] = [f"127.0.0.1:{dns_port}"]
    preset["config"]["web"]["http_proxy"] = f"http://127.0.0.1:{http_port}"
    runtime_preset = private_dir / "bbot_runtime_preset.yml"
    runtime_preset.write_text(yaml.safe_dump(preset, sort_keys=False))
    cmd = [_bbot_bin(), "-p", str(runtime_preset), "-t", *targets, "-y", "--no-deps",
           "-om", "json", "-o", str(private_dir), "-n", "bbot", "--no-color", "-S"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
        rc = r.returncode
        (private_dir / "bbot_stderr.txt").write_text(r.stderr)
    except subprocess.TimeoutExpired:
        rc = "timeout"
    out = private_dir / "bbot" / "output.json"
    events = [json.loads(l) for l in out.read_text().splitlines()] if out.exists() else []

    findings, discovered = [], set()
    module_events = Counter()
    for e in events:
        module_events[e.get("module")] += 1
        if e["type"] == "FINDING" and e.get("scope_distance") == 0:
            findings.append(e["data"])
        elif e["type"] == "DNS_NAME" and e.get("module") == "crt" and e.get("scope_distance", 0) > 0:
            discovered.add(e["data"].lower())
    stderr = (private_dir / "bbot_stderr.txt").read_text() if (private_dir / "bbot_stderr.txt").exists() else ""
    crt_status = [l.split("status code ")[1][:3] for l in stderr.splitlines() if "crt.sh" in l and "status code" in l]
    result = {
        "returncode": rc,
        "preset_text": PRESET.read_text(),
        "command": ["bbot", "-p", "bbot_preset.yml", "-t", *targets, "-y", "--no-deps", "-om", "json"],
        "findings": findings,
        "ct_names_discovered": len(discovered),
        "crt_http_errors": crt_status,
        "module_events": {k: v for k, v in module_events.items() if k},
    }
    discovered.clear()  # names are counted, never kept
    return result


def conclusions(result: dict, apex: str) -> list[dict]:
    out = []
    for f in result["findings"]:
        topic, key = FINDING_TOPICS.get(f.get("name"), ("uncalibrated", ""))
        out.append({
            "framework": "bbot", "rule_id": "efr_dnsposture", "rule_name": f.get("name", ""),
            "topic": topic, "framework_severity": f.get("severity", "INFO").lower(),
            "framework_confidence": f.get("confidence", "").lower(), "hosts": [f.get("host", apex)],
            "evidence_keys": [key.format(h=f.get("host", apex))] if key else [],
            "raw": f"BBOT FINDING [{f.get('severity')}] {f.get('description')} Host: [{f.get('host')}]",
        })
    return out
