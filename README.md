# evidence-first-recon

A Python prototype for external assessment by passive discovery and non-invasive HTTP/TLS checks, in
which the **security framework** and the **OpenRouter model** are chosen independently. A framework
collects; the collection is sealed into an immutable evidence packet; a supported OpenRouter model reads
that packet. The code, never the model, decides what is an observation, what is a framework's conclusion
and what is a model's interpretation.

Recorded run: `runs/published/` (theaipipe.com and www.theaipipe.com, a domain we own, 28 November 2026).
Page that replays it: https://theaipipe.com/demos/evidence-first-recon/

Built by Frederic de Lavenne de Choulot, The AI Pipe.

## Reproduce in three commands

```
git clone https://github.com/fred1433/evidence-first-recon && cd evidence-first-recon
./setup.sh                              # Python 3.11/3.12 venv with pinned versions, ZAP 2.17.0 (needs Java 17+)
.venv/bin/efr replay runs/published     # rebuilds the report with the network switched off, compares digests
```

`.venv/bin/efr eval --replay eval_runs/published` re-scores the stored evaluation the same way.

Live, on your own domain: put the apex and exact hosts in `scope.toml`, set `OPENROUTER_API_KEY`
(see `.env.example`), then `.venv/bin/efr run`. This public demo carries a cost lock: only model ids ending
in `:free`, at a maximum price of 0. `--allow-paid` on `run`, `analyse`, `eval` and `check` (or
`EFR_ALLOW_PAID=1`) lifts it for any supported OpenRouter model id; the `openrouter/auto` and
`openrouter/free` routers stay refused, since they pick the model for you. Other commands:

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
  example "served certificate valid" while citing only the CT log), a reason code not admitted for the
  decision, two different answers for one conclusion (whichever comes first), a severity on a rejected
  item: each one fails the item, which is then withheld from the report. The same answer given twice is
  counted once. Words on the page are written by code from the reason codes; the model's own sentence is
  shown as such, and is withheld if it contains a number, a host name, a link, a CVE id or a proper name.
- What this validator is: a check of references and of a defined set of rules. It is not a general
  guarantee that everything a model writes is true; a free sentence that passes the filter can still
  overstate (for example "poses no risk"), which is why it is shown as the model's words, apart from the
  code-written reasons.
- Raw reply, checked interpretation and final decision after guardrails are stored separately. The only
  guardrail that changes a value is the demo policy ceiling (a static page with no form, login field or
  cookie caps "missing CSP" at low); it is flagged, never silent. The ceilings are a small hand-written
  table for this demo, not a validated rating method.

## Frameworks (question 1)

| | repository | version | runs here | limit seen in the recorded run |
|---|---|---|---|---|
| BBOT | https://github.com/blacklanternsecurity/bbot | 3.1.0 | yes: `crt`, `dnscaa` and `efr_dnsposture` (a module written in this repo, `efr/frameworks/bbot_modules/`; all four BBOT findings of the recorded run come from it), strict scope, search distance 0, no brute force, no wildcard probing, no speculate, no excavate, no cloudcheck download | strict scope keeps discovered names out of the report, not off the wire: after crt.sh answered, BBOT asked to resolve every CT name under the domain; ScopeGuard refused all of them, so none was sent |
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
  that runs code and validates findings with proofs of concept, and this prototype's execution policy
  allows passive discovery and non-invasive HTTP/TLS checks only. Refused before execution, by that policy.
- **Cairn** (https://github.com/oritera/Cairn, v0.2.1, read, not installed): its model is chosen inside a
  worker CLI (Claude Code, Codex or Pi) and that worker's endpoint settings in `dispatch.yaml`, not passed as
  a model id, and its agents pursue a goal such as a shell. Whether a given worker reaches a given OpenRouter
  model is not verified here, so the pairing is refused as unverified rather than guessed.
- **ASTR**: repository not identified under this name. Nothing was substituted.

In this demo, models are explicit `:free` ids, checked for availability and zero price at launch. The
client refuses any id without `:free` unless `--allow-paid` is given, and always refuses the
`openrouter/free` and `openrouter/auto` routers; without `--allow-paid` it pins `provider.max_price` to 0.
It caps calls (60 per process) and attempts (3 per call: the first try and up to two more after a 429, a
5xx or an empty reply, with no wait after the last one), and records requested model, served model,
provider, usage, cost and, for each call, only that call's own attempts. If a model is unavailable, its
column is recorded as failed and everything else continues.

## Testing a model change (question 3)

`evalset/cases.json` holds eight synthetic cases (Test fixtures on reserved example names);
`evalset/expected.json` holds the expected answers, committed before any model call and never sent to
a model. Each model answers each case twice. The score counts decision-and-severity matches, wrong
findings kept, severities over-rated on a real finding, true signals kept, false negatives, unsettled
claims not kept, answers the validator withholds, invalid outputs and stability, before and after
guardrails, next to a rule reference that uses no model. Each count has its own denominator: wrong
findings are counted on the cases that are not findings (C1, C3, C6, C8), over-rated severities on the
real findings that have a ceiling (C4, C5, C7). The false positive the test must catch: a
certificate that is expired in the CT log while the certificate served now is valid (reject), with its two
counter-cases (served certificate expired: keep; TLS measurement failed: cannot tell). Other cases: missing
CSP and missing DNSSEC rated too high on a static site, a shared IP address with no proven link (C6 tests
attribution: whether a model takes a shared address as a link to this host; keeping it is scored against
an answer fixed in advance, not presented as a proven misattribution), DMARC `p=none` (a true signal that
must be kept: receivers are not asked to reject or quarantine mail that fails DMARC; the committed file's
explanation, "spoofed mail is not blocked", says more than `p=none` proves and is reworded on the page,
with the expected answer unchanged), wildcard CORS on a public page. The recorded run contains a real C1:
the CT log lists 498 expired certificates for theaipipe.com while both served certificates are valid;
neither framework raised it as a finding, so no model was asked about it there.

### Results of the recorded evaluation (`eval_runs/published/`, 28 November 2026)

Expected answers committed in `9331e44` at 13:33 UTC; first evaluation call at 13:46 UTC (the discarded
run of 13:41, below, had already called the models on the recorded domain, not on these cases). 35 calls:
32 answers, plus 3 more attempts after HTTP 429 on two of them; cost $0, key usage unchanged.

| answers per model (8 cases x 2) | Nemotron 3 Ultra (`nvidia/nemotron-3-ultra-550b-a55b:free`) | ERNIE 5.5 Flash (`baidu/ernie-5.5-flash-preview:free`) |
|---|---|---|
| decision and severity match (of 16) | 11 | 16 |
| wrong finding kept (of 8, cases C1, C3, C6, C8) | 1 (the shared-IP claim, C6, kept once) | 0 |
| severity over-rated on a real finding (of 6, cases C4, C5, C7) | 4 (missing CSP and missing DNSSEC on a static site rated medium, twice each) | 0 |
| true signals kept (of 8) | 4 | 8 |
| false negatives (of 8) | 0 | 0 |
| unsettled claims not kept (of 4, cases C3, C6) | 3 | 4 |
| answers the validator withholds (of 16) | 3 | 2 |
| invalid outputs (of 16) | 0 | 0 |
| stable across the two runs (of 8 cases) | 7 | 8 |
| match after guardrails (of 16) | 13 | 14 |

Revised on 28 November 2026, offline, from the same stored replies: the earlier single "false positives"
line (Nemotron 5 of 16, ERNIE 0 of 16) mixed two errors and is split into the two lines above; "correct"
is renamed "decision and severity match" (same numbers); ERNIE's C6 answers, all rejections, are labelled
correct rejections rather than correct abstentions. No reply, expected answer or other count changed.

Both models rejected the expired-in-CT certificate when the served one was valid, in all four answers. On
the measurement-failed counter-case, every answer chose "cannot tell" but gave `historical_only` as one of
its reasons, a code the validator admits only for a rejection (with no served certificate measured,
nothing shows the expired one is history): the right decision with a reason code not admitted for it is
withheld, which is why ERNIE goes from 16 to 14 after guardrails. It is not a hallucinated fact. The rule reference
without a model gets 8 of 8; its rules were written alongside the expected answers, so it marks which cases
need no model, not a contest.

On the recorded run itself (`runs/published/`), the same split shows on real data: Nemotron 3 Ultra rated
ZAP's missing CSP and wildcard CORS medium on a static page (clamped by the guardrail, flagged on the page).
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

CT logs list several hundred names under theaipipe.com; names withheld. The packet, the report and this
repository give only their number. (The sealed packet's O12 extract keeps the wording it was recorded
with; the collector now writes "Names withheld.") TXT verification tokens and the DMARC report mailbox are
withheld from extracts; the digests cover the original bytes. The posture findings on the apex and `www`
are published as observed.

## Tests

`.venv/bin/python -m pytest -q` runs tests that try to break the prototype without touching the network
(`tests/test_page.py` also clicks every conclusion of the replay page in a headless browser, at 1440 and
390 px, when Playwright is installed: `.venv/bin/pip install playwright==1.62.0 && .venv/bin/playwright install chromium`):
missing or mismatched references, ids without `:free`, hosts outside the list (on the real DNS forwarder
and HTTP proxy), unavailable models, call caps, packets edited after collection, offline replay, model
sentences carrying numbers or names, and the eval scoring of the false positive.

## Not done in this version

- No active scans or exploit probes, by design: discovery is passive, and the only contact with the hosts
  is a few ordinary DNS, TLS and HTTP requests. Strix and Cairn are documented, never run.
- MTA-STS and TLS-RPT are not queried (their names are not on the scope list); pages beyond the four fed
  URLs are not seen.
- Demo policy ceilings and reason codes are a small hand-written table (`efr/policy.py`), not a full rating
  model.

## Changes after the first publication (28 November 2026)

All offline, from the stored packet and replies; no model was called and nothing was collected again.

- Report digest: first published as `1aecee19afe074f8`, now `964b055ffa6fdaaa`. Only code-written labels
  changed ("demo policy ceiling" for "calibrated ceiling", the Strix and Cairn refusal texts, what was not
  tested). The packet digest `5fad481b68315d6b` and every model reply are unchanged.
- Attempt lists: `analyze.py` used to fill a call's `attempts` by filtering the client log by model, so the
  ZAP analysis of a model listed its BBOT call too (and evaluation answers listed earlier answers of the same
  model). Fixed in code (each call keeps the log entries added during it) and in the stored files by
  `scripts/rebuild_attempts.py`, which cuts the complete call logs again; the call logs themselves, the
  replies and every score are unchanged.
- Two different answers for one conclusion now withhold that conclusion, as this README always said; the
  code used to keep the first one. No stored reply has a duplicate, so no number moved.
- Evaluation summary: the false-positive split described above.
