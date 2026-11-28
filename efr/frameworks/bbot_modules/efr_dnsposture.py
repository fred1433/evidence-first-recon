"""efr_dnsposture: a small BBOT module written for this prototype.

It runs inside BBOT like any built-in module: it watches in-scope DNS_NAME events and asks
four ordinary DNS questions about each (DMARC policy, DNSSEC delegation, CAA, SPF), then emits
BBOT FINDING events. It never resolves a name it was not handed by BBOT's scope.
"""
from bbot.modules.base import BaseModule


def _texts(result):
    out = []
    for a in getattr(getattr(result, "response", None), "answers", []) or []:
        rd = a.rdata
        txt = rd.get("TXT") if isinstance(rd, dict) else None
        if isinstance(txt, dict) and "txt_data" in txt:
            out.append("".join(bytes(chunk).decode("utf-8", "replace") for chunk in txt["txt_data"]))
        else:
            out.append(str(rd))
    return out


class efr_dnsposture(BaseModule):
    watched_events = ["DNS_NAME"]
    produced_events = ["FINDING"]
    flags = ["passive", "safe"]
    meta = {"description": "DMARC, DNSSEC, CAA and SPF posture of in-scope apex names (efr prototype)",
            "author": "evidence-first-recon", "created_date": "2026-11-28"}
    scope_distance_modifier = 0

    async def filter_event(self, event):
        if event.scope_distance > 0:
            return False, "event is not in scope"
        if str(event.host).count(".") != 1:
            return False, "apex names only"
        return True

    async def _finding(self, event, name, severity, description):
        await self.emit_event({"host": str(event.host), "name": name, "severity": severity,
                               "confidence": "HIGH", "description": description}, "FINDING", parent=event,
                              tags=["efr-dnsposture"])

    async def handle_event(self, event):
        host = str(event.host)
        dmarc = _texts(await self.helpers.dns.resolve_full(f"_dmarc.{host}", "TXT"))
        dmarc = [t for t in dmarc if "v=DMARC1" in t.replace('"', "")]
        if not dmarc:
            await self._finding(event, "DMARC record missing", "MEDIUM", "No v=DMARC1 TXT record at _dmarc")
        else:
            rec = dmarc[0].replace('"', "").replace(" ", "")
            if "p=none" in rec:
                await self._finding(event, "DMARC policy is monitoring only (p=none)", "LOW",
                                    "DMARC record present with p=none: receivers are not asked to reject or quarantine")
        ds = _texts(await self.helpers.dns.resolve_full(host, "DS"))
        if not ds:
            await self._finding(event, "DNSSEC not enabled (no DS record)", "INFO",
                                "The parent zone publishes no DS record for this name")
        caa = (await self.helpers.dns.resolve_full(host, "CAA")).response.answers
        if not caa:
            await self._finding(event, "No CAA record", "INFO",
                                "No CAA record restricts which certificate authorities may issue for this name")
        spf = [t for t in _texts(await self.helpers.dns.resolve_full(host, "TXT")) if "v=spf1" in t]
        if spf and "~all" in spf[0]:
            await self._finding(event, "SPF ends in softfail (~all)", "INFO",
                                "SPF record ends with ~all rather than -all")
