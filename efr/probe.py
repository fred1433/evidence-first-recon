"""The prototype's own ordinary checks: one TLS handshake per listed host, one CT log lookup.

They exist so that a model can be checked against the certificate actually served, not
only against what a log says was once issued. Both go through the ScopeGuard.
"""
from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from .scope import ScopeGuard, ScopeViolation, utcnow


def _name(n: x509.Name, oid) -> str:
    v = n.get_attributes_for_oid(oid)
    return v[0].value if v else ""


def tls_observation(guard: ScopeGuard, host: str, hosts) -> dict:
    at = utcnow()
    try:
        hs = guard.tls_handshake(host, 443)
    except ScopeViolation:
        raise
    except Exception as exc:
        return {"key": f"tls:{host}", "kind": "tls.served_certificate", "host": host, "observed_at": at,
                "source": "efr-probe", "upstream": f"{host}:443", "request": f"TLS handshake, SNI {host}",
                "extract": f"handshake failed: {type(exc).__name__}", "fields": {"error": type(exc).__name__},
                "sha256": hashlib.sha256(b"").hexdigest(), "status": "collection_failed"}
    cert = x509.load_der_x509_certificate(hs["der"])
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    listed = [s for s in sans if s in hosts]
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    valid = nb <= now <= na and host in sans
    fields = {"issuer_o": _name(cert.issuer, NameOID.ORGANIZATION_NAME), "issuer_cn": _name(cert.issuer, NameOID.COMMON_NAME),
              "not_before": nb.date().isoformat(), "not_after": na.date().isoformat(), "valid_now": bool(valid),
              "host_in_san": host in sans, "san_listed": listed, "san_other_count": len(sans) - len(listed),
              "tls_version": hs["tls_version"]}
    extract = (f"{hs['tls_version']}  issuer: {fields['issuer_o']} / {fields['issuer_cn']}\n"
               f"not before: {nb.isoformat()}\nnot after:  {na.isoformat()}\n"
               f"SAN for listed hosts: {', '.join(listed) or 'none'} (+{fields['san_other_count']} other names, not shown)")
    return {"key": f"tls:{host}", "kind": "tls.served_certificate", "host": host, "observed_at": at, "source": "efr-probe",
            "upstream": f"{host}:443", "request": f"TLS handshake, SNI {host}", "extract": extract, "fields": fields,
            "sha256": hashlib.sha256(hs["der"]).hexdigest(), "status": "observed"}


def ct_observation(guard: ScopeGuard, http_port: int, apex: str, hosts) -> dict:
    """crt.sh lookup for the exact apex identity. Only listed names are kept; the rest are counted."""
    at = utcnow()
    url = f"https://crt.sh/?q={apex}&output=json"
    base = {"key": f"ct:log:{apex}", "kind": "ct.certificate_log", "host": apex, "observed_at": at, "source": "efr-probe",
            "upstream": "crt.sh", "request": f"GET https://crt.sh/?q={apex}&output=json"}
    statuses = []
    try:
        for attempt in (1, 2):  # crt.sh often answers 502 under load; one retry, then report the failure
            with httpx.Client(proxy=f"http://127.0.0.1:{http_port}", timeout=90, trust_env=False) as c:
                r = c.get(url, headers={"User-Agent": "evidence-first-recon/0.1"})
            statuses.append(str(r.status_code))
            if r.status_code == 200:
                break
            time.sleep(15)
        if r.status_code != 200:
            raise RuntimeError("HTTP " + ", ".join(statuses))
        rows = r.json()
    except Exception as exc:
        why = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
        return {**base, "extract": f"crt.sh lookup failed: {why}", "fields": {"error": why},
                "sha256": hashlib.sha256(b"").hexdigest(), "status": "collection_failed"}
    now = datetime.now(timezone.utc).date().isoformat()
    seen, entries = set(), []
    for row in rows:
        key = row.get("serial_number") or row.get("id")
        if key in seen:
            continue
        seen.add(key)
        names = {n.strip().lower() for n in (row.get("name_value") or "").splitlines()}
        entries.append({"not_after": (row.get("not_after") or "")[:10], "listed": sorted(names & set(hosts)),
                        "other": len(names - set(hosts)), "issuer": (row.get("issuer_name") or "").split("O=")[-1].split(",")[0]})
    expired = [e for e in entries if e["not_after"] and e["not_after"] < now]
    latest_expired = max((e["not_after"] for e in expired), default=None)
    fields = {"certificates": len(entries), "expired_count": len(expired), "unexpired_count": len(entries) - len(expired),
              "latest_expired_not_after": latest_expired, "as_of": now}
    extract = (f"{len(entries)} distinct certificates logged for {apex}\n"
               f"{len(expired)} expired (latest expiry {latest_expired}), {len(entries) - len(expired)} not yet expired\n"
               f"names other than the listed hosts are counted, not shown")
    return {**base, "extract": extract, "fields": fields, "sha256": hashlib.sha256(r.content).hexdigest(), "status": "observed"}


def run(guard: ScopeGuard, http_port: int, hosts) -> list[dict]:
    guard.phase = "probe"
    obs = [tls_observation(guard, h, hosts) for h in hosts]
    obs.append(ct_observation(guard, http_port, hosts[0], hosts))
    return obs
