"""ScopeGuard: the network policy, enforced in code.

Every packet the collectors send leaves through this module:
  * a DNS forwarder (UDP, 127.0.0.1) that answers only for an allow-list of names,
  * an HTTP proxy (CONNECT and plain GET) that opens only allow-listed host:port pairs,
  * direct helpers for the prototype's own TLS handshake.

Anything discovered during the run (a subdomain in CT, a CNAME target, an IP, a
redirect) never becomes a target: it is not on the list, so the guard refuses it.
Refused destinations are counted, never written down by name.
"""
from __future__ import annotations

import hashlib
import socket
import socketserver
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

# The only two hosts this prototype may touch on the target side.
TARGET_HOSTS = ("theaipipe.com", "www.theaipipe.com")
# Well-known policy names that hang off a target (asked for by name, never discovered).
POLICY_NAMES = ("_dmarc.theaipipe.com",)
# Passive sources: third-party databases queried about the domain, not the domain itself.
PASSIVE_SOURCES = ("crt.sh",)
UPSTREAM_RESOLVER = "1.1.1.1"

CAPS = {"dns": 40, "tls": 4, "http": 8, "passive": 4}
MAX_CONCURRENCY = 2

WITHHELD = "[name withheld: not on the scope list]"


class ScopeViolation(Exception):
    """Raised when code asks for a destination outside the policy."""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Entry:
    seq: int
    at: str
    phase: str
    channel: str  # dns | tls | http | passive
    dest: str
    detail: str
    decision: str  # allowed | refused
    reason: str
    result: str = ""


@dataclass
class ScopeGuard:
    targets: tuple = TARGET_HOSTS
    policy_names: tuple = POLICY_NAMES
    passive_sources: tuple = PASSIVE_SOURCES
    caps: dict = field(default_factory=lambda: dict(CAPS))
    phase: str = "setup"
    entries: list = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _sem: threading.Semaphore = field(default_factory=lambda: threading.Semaphore(MAX_CONCURRENCY))
    dns_answers: list = field(default_factory=list)
    # distinct refused names, kept only as salted digests so they can be counted, never read
    refused_name_digests: dict = field(default_factory=dict)
    _salt: bytes = field(default_factory=lambda: __import__("os").urandom(16))

    # ---- policy -------------------------------------------------------
    def classify(self, channel: str, host: str, port: int | None = None) -> tuple[str, str]:
        host = (host or "").lower().rstrip(".")
        if channel == "dns":
            if host in self.targets or host in self.policy_names:
                return "allowed", "listed name"
            if host in self.passive_sources:
                return "allowed", "passive source"
            return "refused", "name not on the scope list"
        if channel in ("tls", "http"):
            if host in self.passive_sources and port == 443:
                return "allowed", "passive source"
            if host in self.targets and port in (80, 443):
                return "allowed", "listed host"
            return "refused", "host not on the scope list"
        return "refused", "unknown channel"

    def _count(self, channel: str) -> int:
        return sum(1 for e in self.entries if e.channel == channel and e.decision == "allowed")

    def check(self, channel: str, host: str, port: int | None = None, detail: str = "") -> Entry:
        """Decide, log, and raise on refusal. Returns the log entry."""
        decision, reason = self.classify(channel, host, port)
        chan = "passive" if (decision == "allowed" and host in self.passive_sources) else channel
        with self._lock:
            if decision == "allowed" and self._count(chan) >= self.caps.get(chan, 0):
                decision, reason = "refused", f"cap of {self.caps.get(chan, 0)} {chan} requests reached"
            if decision != "allowed":
                apex = self.targets[0] if self.targets else ""
                under = host.endswith("." + apex) if apex else False
                d = hashlib.sha256(self._salt + host.encode()).hexdigest()
                self.refused_name_digests.setdefault((self.phase, channel, under), set()).add(d)
            shown = host if decision == "allowed" else WITHHELD
            shown_detail = detail if decision == "allowed" else ""
            dest = f"{shown}:{port}" if (port and decision == "allowed") else shown
            e = Entry(len(self.entries) + 1, utcnow(), self.phase, chan, dest, shown_detail, decision, reason)
            self.entries.append(e)
        if decision != "allowed":
            raise ScopeViolation(reason)
        return e

    # ---- summaries ----------------------------------------------------
    def summary(self) -> dict:
        allowed = [e for e in self.entries if e.decision == "allowed"]
        refused = [e for e in self.entries if e.decision == "refused"]
        by = {}
        for e in allowed:
            by[e.channel] = by.get(e.channel, 0) + 1
        distinct = {f"{p}/{c}/{'under_domain' if u else 'elsewhere'}": len(v)
                    for (p, c, u), v in sorted(self.refused_name_digests.items())}
        return {
            "outbound_requests": len(allowed),
            "refused_distinct_names": distinct,
            "by_channel": by,
            "refused": len(refused),
            "active_probes": 0,  # the guard offers no probe beyond DNS query, TLS handshake, HTTP GET
            "targets": list(self.targets),
            "caps": self.caps,
            "max_concurrency": MAX_CONCURRENCY,
        }

    def log(self) -> list[dict]:
        return [e.__dict__.copy() for e in self.entries]

    # ---- guarded direct actions ----------------------------------------
    def tls_handshake(self, host: str, port: int = 443, timeout: float = 8.0) -> dict:
        """One ordinary TLS handshake; returns the served certificate (no request is sent)."""
        entry = self.check("tls", host, port, "TLS handshake, SNI=" + host)
        with self._sem:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # we record validity ourselves instead of aborting
            raw = socket.create_connection((host, port), timeout=timeout)
            try:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    der = s.getpeercert(binary_form=True)
                    version = s.version()
            finally:
                raw.close()
        entry.result = "handshake completed"
        return {"der": der, "tls_version": version}


# ---------------------------------------------------------------------------
# DNS forwarder
# ---------------------------------------------------------------------------
class _DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        guard: ScopeGuard = self.server.guard  # type: ignore[attr-defined]
        try:
            q = dns.message.from_wire(data)
        except Exception:
            return
        qname = str(q.question[0].name).rstrip(".").lower() if q.question else ""
        qtype = dns.rdatatype.to_text(q.question[0].rdtype) if q.question else "?"
        try:
            entry = guard.check("dns", qname, None, f"{qtype} {qname}")
        except ScopeViolation:
            r = dns.message.make_response(q)
            r.set_rcode(dns.rcode.REFUSED)
            sock.sendto(r.to_wire(), self.client_address)
            return
        try:
            with guard._sem:
                resp = dns.query.udp(q, UPSTREAM_RESOLVER, timeout=4)
            wire = resp.to_wire()
            entry.result = dns.rcode.to_text(resp.rcode())
            with guard._lock:
                guard.dns_answers.append({
                    "seq": entry.seq, "at": entry.at, "phase": guard.phase, "qname": qname, "qtype": qtype,
                    "rcode": dns.rcode.to_text(resp.rcode()),
                    "answers": [rr.to_text() for rr in resp.answer],
                    "authority": [rr.to_text() for rr in resp.authority],
                    "ad_flag": bool(resp.flags & 0x0020),
                    "wire_sha256": hashlib.sha256(wire).hexdigest(),
                })
            sock.sendto(wire, self.client_address)
        except Exception as exc:  # upstream timeout etc.
            entry.result = f"upstream error: {type(exc).__name__}"
            r = dns.message.make_response(q)
            r.set_rcode(dns.rcode.SERVFAIL)
            sock.sendto(r.to_wire(), self.client_address)


class _ThreadedUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# HTTP proxy (CONNECT tunnels and plain-HTTP GET)
# ---------------------------------------------------------------------------
class _HTTPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        guard: ScopeGuard = self.server.guard  # type: ignore[attr-defined]
        c = self.request
        c.settimeout(120)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            chunk = c.recv(4096)
            if not chunk:
                return
            head += chunk
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        if len(parts) < 3:
            return
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            port = int(port or 443)
            chan = "http"
            try:
                entry = guard.check(chan, host, port, f"CONNECT {host}:{port}")
            except ScopeViolation:
                c.sendall(b"HTTP/1.1 403 Forbidden by ScopeGuard\r\nContent-Length: 0\r\n\r\n")
                return
            try:
                up = socket.create_connection((host, port), timeout=15)
                up.settimeout(120)
            except Exception as exc:
                entry.result = f"connect failed: {type(exc).__name__}"
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            entry.result = "tunnel opened"
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            try:
                first = c.recv(1, socket.MSG_PEEK)
            except Exception:
                first = b""
            if first and first[0] != 0x16 and port == 443:
                # Some clients (blasthttp 0.10.1, used by BBOT 3.1.0) send plain HTTP inside the
                # tunnel. The guard then originates TLS itself, with normal certificate checks,
                # relays exactly one request (Connection: close) and records its request line and
                # status, so a client retry shows up as a new logged connection.
                up = ssl.create_default_context().wrap_socket(up, server_hostname=host)
                req = b""
                while b"\r\n\r\n" not in req and len(req) < 65536:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    req += chunk
                head_, _, rest = req.partition(b"\r\n\r\n")
                lines = [l for l in head_.split(b"\r\n") if not l.lower().startswith((b"connection", b"proxy-connection", b"keep-alive"))]
                lines.append(b"Connection: close")
                first_line = lines[0].decode("latin-1")
                entry.detail = f"{first_line.split(' ')[0]} https://{host}{first_line.split(' ')[1] if ' ' in first_line else ''}"
                up.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
                status = b""
                try:
                    while True:
                        d = up.recv(65536)
                        if not d:
                            break
                        if not status:
                            status = d.split(b"\r\n", 1)[0]
                        c.sendall(d)
                except Exception:
                    pass
                entry.result = "TLS originated by guard; " + status.decode("latin-1", "replace")[:40]
                for sck in (c, up):
                    try:
                        sck.close()
                    except Exception:
                        pass
                return
            _pipe(c, up)
            return
        if method not in ("GET", "HEAD"):
            c.sendall(b"HTTP/1.1 405 Method refused by ScopeGuard\r\nContent-Length: 0\r\n\r\n")
            return
        if not target.startswith("http://"):
            return
        rest = target[len("http://"):]
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        port = int(port or 80)
        try:
            entry = guard.check("http", host, port, f"{method} http://{host}/{path}")
        except ScopeViolation:
            c.sendall(b"HTTP/1.1 403 Forbidden by ScopeGuard\r\nContent-Length: 0\r\n\r\n")
            return
        lines = head.split(b"\r\n")
        lines[0] = f"{method} /{path} HTTP/1.1".encode()
        lines = [l for l in lines if not l.lower().startswith((b"proxy-connection", b"connection"))]
        idx = lines.index(b"") if b"" in lines else len(lines)
        lines.insert(idx, b"Connection: close")
        try:
            up = socket.create_connection((host, port), timeout=15)
            up.settimeout(120)
        except Exception as exc:
            entry.result = f"connect failed: {type(exc).__name__}"
            return
        up.sendall(b"\r\n".join(lines))
        entry.result = "forwarded"
        _pipe(c, up)


def _pipe(a: socket.socket, b: socket.socket) -> None:
    def fwd(src, dst):
        try:
            while True:
                d = src.recv(65536)
                if not d:
                    break
                dst.sendall(d)
        except Exception:
            pass
        finally:
            for s in (dst,):
                try:
                    s.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

    t = threading.Thread(target=fwd, args=(b, a), daemon=True)
    t.start()
    fwd(a, b)
    t.join(130)
    for s in (a, b):
        try:
            s.close()
        except Exception:
            pass


class _ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class GuardServers:
    """Starts the DNS forwarder and HTTP proxy on 127.0.0.1 (random free ports)."""

    def __init__(self, guard: ScopeGuard):
        self.guard = guard
        self.dns = _ThreadedUDP(("127.0.0.1", 0), _DNSHandler)
        self.dns.guard = guard  # type: ignore[attr-defined]
        self.http = _ThreadedTCP(("127.0.0.1", 0), _HTTPHandler)
        self.http.guard = guard  # type: ignore[attr-defined]
        self.dns_port = self.dns.server_address[1]
        self.http_port = self.http.server_address[1]
        self._threads = []

    def __enter__(self):
        for srv in (self.dns, self.http):
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def __exit__(self, *exc):
        for srv in (self.dns, self.http):
            srv.shutdown()
            srv.server_close()
        time.sleep(0.05)
