# evidence-first-recon

A Python prototype for passive external assessment in which the **security framework** and the
**OpenRouter model** are chosen independently. A framework collects; the collection is sealed into an
immutable evidence packet; any model reads that packet. The code, never the model, decides what is an
observation, what is a framework's conclusion and what is a model's interpretation.

Recorded run: `runs/published/` (theaipipe.com and www.theaipipe.com, a domain we own, 28 November 2026).
Page that replays it: https://theaipipe.com/demos/evidence-first-recon/

Built by Frederic de Lavenne de Choulot, The AI Pipe.

## Reproduce in three commands

```
git clone https://github.com/fred1433/evidence-first-recon && cd evidence-first-recon
./setup.sh                              # Python 3.11/3.12 venv with pinned versions, ZAP 2.17.0 (needs Java 17+)
.venv/bin/efr replay runs/published     # rebuilds the report with the network switched off, compares digests
```

Live, on your own domain: put the apex and exact hosts in `scope.toml`, set `OPENROUTER_API_KEY`
(see `.env.example`), then `.venv/bin/efr run`. Other commands:

| command | what it does |
|---|---|
| `efr run` | collect once (BBOT, ZAP, own TLS and CT checks), then 2 frameworks x 2 models |
| `efr analyse --run DIR --framework zap --model ID` | add a model to an existing packet; never collects again |
| `efr replay DIR` | rebuild the report from stored files, offline; exit 1 if the digest differs |
| `efr eval` / `efr eval --replay DIR` | 8 fixed cases x 2 models x 2 repetitions; re-score stored replies offline |
| `efr frameworks` / `efr check FRAMEWORK MODEL` | registry; which pairings are refused before execution |

## The three levels, enforced by type

- **Observation** (`efr/contract.py`): a DNS answer, TLS certificate, HTTP response or CT lookup, with host,
  time, the request, a raw extract, the upstream source (two paths to crt.sh are one source, not two
  confirmations) and the SHA-256 of the raw bytes. Built only by collector code. States are distinct:
  observed, nothing found, not tested, collection failed.
- **Framework conclusion**: a BBOT `FINDING` or a ZAP alert, with the observation ids the adapter attached.
- **Model interpretation**: decision (`keep`, `reject`, `unknown`), severity, one or two reason codes,
  cited observation ids, uncertainty, and an optional sentence. `efr/policy.py` checks every reply: an id
  that is not in the packet, a claim with no evidence, a reason the cited evidence does not support (for
  example "served certificate valid" while citing only the CT log), two answers for one conclusion, a
  severity on a rejected item: each one fails the item, which is then withheld from the report. Words on
  the page are written by code from the reason codes; the model's own sentence is shown as such, and is
  withheld if it contains a number, a host name, a link, a CVE id or a proper name.
- Raw reply, checked interpretation and final decision after guardrails are stored separately. The only
  guardrail that changes a value is the severity ceiling (a static page with no form, login field or cookie
  caps "missing CSP" at low); it is flagged, never silent.

## Frameworks (question 1)

| | repository | version | runs here | limit seen in the recorded run |
|---|---|---|---|---|
| BBOT | https://github.com/blacklanternsecurity/bbot | 3.1.0 | yes: `crt`, `dnscaa` and `efr_dnsposture` (a module in this repo), strict scope, search distance 0, no brute force, no wildcard probing, no speculate, no excavate, no cloudcheck download | strict scope keeps discovered names out of the report, not off the wire: after crt.sh answered, BBOT asked to resolve every CT name under the domain; ScopeGuard refused all of them, so none was sent |
| ZAP | https://github.com/zaproxy/zaproxy | 2.17.0 | yes: daemon, `-silent`, Safe mode, passive rules only, fed four fixed GET requests by a client that follows no redirect; active-scan and spider lists recorded empty | rates by rule, not by site: CSP missing, wildcard CORS and missing SRI come out Medium on a static page with no form, login or cookie; and it judges only the responses it is fed |

The preset is `efr/frameworks/bbot_preset.yml`. BBOT 3.1.0 details met while integrating, both visible in
the code: its core-dependency installer asks for sudo to add 7z and OpenSSL headers that none of the three
modules uses, so the adapter writes the installer's own cache marker in an isolated BBOT home; and its HTTP
client (blasthttp 0.10.1) sends plain HTTP inside a proxy tunnel, so the guard originates TLS for that
passive source, with normal certificate checks, and records each request line and status.

## Framework and model independence (question 2)

Neither BBOT nor ZAP calls a model, so independence comes from the data: one packet per collection, sealed
by its digest; every analysis records the digest it read, and the report refuses an analysis made from
another packet. `efr analyse` adds a model without collecting again. The combination is checked before
anything runs (`efr/frameworks/__init__.py`); an incompatible one is declared, never replaced:

- **Strix** (https://github.com/usestrix/strix, v1.7.1, read, not installed): takes `STRIX_LLM`, for
  example `openrouter/<model>`, through LiteLLM, so the model side would fit; but it is an autonomous agent
  that runs code and validates findings with proofs of concept, and this prototype's policy is passive.
  Refused before execution.
- **Cairn** (https://github.com/oritera/Cairn, v0.2.1, read, not installed): its model is chosen inside a
  worker CLI (Claude Code, Codex or Pi) and that worker's endpoint settings in `dispatch.yaml`, not passed as
  a model id, and its agents pursue a goal such as a shell. Whether a given worker reaches a given OpenRouter
  model is not verified here, so the pairing is declared incompatible rather than guessed.
- **ASTR**: repository not identified under this name. Nothing was substituted.

Models are explicit `:free` ids, checked for availability and zero price at launch. The client refuses any
id without `:free`, and the `openrouter/free` and `openrouter/auto` routers; it pins `provider.max_price` to
0, caps calls (60 per process) and retries (3 per call), and records requested model, served model,
provider, usage and cost. If a model is unavailable, its column is recorded as failed and everything else
continues.

## Testing a model change (question 3)

`evalset/cases.json` holds eight synthetic cases (Test fixtures on reserved example names);
`evalset/expected.json` holds the expected answers, committed before the first model call and never sent to
a model. Each model answers each case twice. The score counts false positives, true signals kept, false
negatives, correct abstentions, claims without valid evidence, invalid outputs and stability, before and
after guardrails, next to a rule reference that uses no model. The false positive the test must catch: a
certificate that is expired in the CT log while the certificate served now is valid (reject), with its two
counter-cases (served certificate expired: keep; TLS measurement failed: cannot tell). Other cases: missing
CSP and missing DNSSEC rated too high on a static site, a shared IP address with no proven link, DMARC
`p=none` (a true signal that must be kept), wildcard CORS on a public page.

### Results of the recorded evaluation (`eval_runs/published/`, 28 November 2026)

Expected answers committed in `9331e44` at 13:33 UTC; first model call at 13:46 UTC. 35 calls (32 answers
plus 3 retries after HTTP 429), cost $0, key usage unchanged.

| out of 16 answers per model (8 cases x 2) | Nemotron 3 Ultra (`nvidia/nemotron-3-ultra-550b-a55b:free`) | ERNIE 5.5 Flash (`baidu/ernie-5.5-flash-preview:free`) |
|---|---|---|
| correct | 11 | 16 |
| false positives | 5 (missing CSP and missing DNSSEC on a static site rated medium, twice each; the shared-IP claim kept once) | 0 |
| true signals kept (of 8) | 4 | 8 |
| false negatives (of 8) | 0 | 0 |
| correct abstentions (of 4) | 3 | 4 |
| reason not supported by its own evidence | 3 | 2 |
| invalid outputs | 0 | 0 |
| stable across the two runs (of 8 cases) | 7 | 8 |
| correct after guardrails | 13 | 14 |

Both models rejected the expired-in-CT certificate when the served one was valid, in all four answers. On
the measurement-failed counter-case, every answer chose "cannot tell" but gave `historical_only` as one of
its reasons, which the code rejects (with no served certificate measured, nothing shows the expired one is
history): the right decision for a wrong reason is withheld, not counted as support. The rule reference
without a model gets 8 of 8; its rules were written alongside the expected answers, so it marks which cases
need no model, not a contest.

On the recorded run itself (`runs/published/`), the same split shows on real data: Nemotron 3 Ultra rated
ZAP's missing CSP and wildcard CORS medium on a static page (clamped by the guardrail, flagged on the page);
Two of its seven ZAP answers were withheld: it kept the suspicious-comments and SRI alerts with the reason `pattern_match_only`, which can only support a rejection. ERNIE 5.5 Flash kept CSP at low and rejected the wildcard CORS alert. Both kept the four BBOT findings with
the same decisions and severities.

A first run at 13:41 UTC exposed two bugs before anything was published: ZAP's site-tree entries (never
sent, no response) were taken as HTTP evidence, and the reason `header_present` could not support keeping a
rule about a header's value (wildcard CORS). Both were fixed and the run was repeated from scratch at
13:46 UTC; that second run is the one published.

## Network policy (ScopeGuard, `efr/scope.py`)

- Targets: the hosts in `scope.toml` only, ports 443 and 80. Policy names asked for by name: `_dmarc.<apex>`.
  Passive source: crt.sh. Nothing discovered (subdomain, CNAME, IP, redirect) becomes a target.
- Every packet leaves through the guard: a DNS forwarder on 127.0.0.1 that answers only listed names, an
  HTTP proxy that opens only listed host:port pairs, and the prototype's own TLS handshake. Caps: 40 DNS,
  4 TLS, 8 HTTP, 4 passive-source requests; at most 2 at a time.
- Each request is logged with phase, channel, destination, request line and result. A refused destination
  is logged without its name and counted by salted digest. No port scan, no request to an IP address.
- Model calls go to OpenRouter only; they never touch the hosts.

## Confidentiality of the recorded run

CT logs list several hundred names under theaipipe.com that belong to client work. The packet, the report
and this repository give only their number. TXT verification tokens and the DMARC report mailbox are
withheld from extracts; the digests cover the original bytes. The posture findings on the apex and `www`
are published as observed.

## Tests

`.venv/bin/python -m pytest -q` runs tests that try to break the prototype without touching the network:
missing or mismatched references, ids without `:free`, hosts outside the list (on the real DNS forwarder
and HTTP proxy), unavailable models, call caps, packets edited after collection, offline replay, model
sentences carrying numbers or names, and the eval scoring of the false positive.

## Not done in this version

- No active check of any kind, by design. Strix and Cairn are documented, never run.
- MTA-STS and TLS-RPT are not queried (their names are not on the scope list); pages beyond the four fed
  URLs are not seen.
- Severity ceilings and reason codes are a small hand-written table (`efr/policy.py`), not a full rating
  model.
