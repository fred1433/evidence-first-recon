"""Evidence packets: one per collection, immutable, addressed by their SHA-256."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contract import Conclusion, Observation


class PacketTampered(Exception):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def seal(body: dict) -> dict:
    """Return the packet with its digest. The digest covers everything except itself."""
    body = json.loads(canonical(body))
    return {"sha256": digest(body), "body": body}


def write(packet: dict, path: Path) -> None:
    path.write_text(json.dumps(packet, sort_keys=True, indent=1, ensure_ascii=False) + "\n")


def load(path: Path, expected_sha: str | None = None) -> dict:
    """Load and verify. Any change after collection makes this raise."""
    packet = json.loads(Path(path).read_text())
    actual = digest(packet["body"])
    if actual != packet.get("sha256"):
        raise PacketTampered(f"packet digest mismatch: stored {packet.get('sha256','')[:12]}, computed {actual[:12]}")
    if expected_sha and actual != expected_sha:
        raise PacketTampered(f"packet is not the one analysed: expected {expected_sha[:12]}, got {actual[:12]}")
    return packet


def observations(packet: dict) -> dict[str, Observation]:
    out = {}
    for o in packet["body"]["observations"]:
        out[o["id"]] = Observation(**{**o, "fields": o.get("fields", {})})
    return out


def conclusions(packet: dict, framework: str) -> list[Conclusion]:
    out = []
    for c in packet["body"]["conclusions"]:
        if c["framework"] == framework:
            out.append(Conclusion(**{**c, "hosts": tuple(c["hosts"]), "evidence": tuple(c["evidence"])}))
    return out
