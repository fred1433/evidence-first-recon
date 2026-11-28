"""Tests that try to break the prototype. None of them touches the network."""
from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path

import dns.message
import dns.rcode
import httpx
import pytest

from efr import analyze, cli, evaluate, packet, policy, report
from efr.contract import Conclusion, Observation, note_problems
from efr.frameworks import Incompatible, check_combination
from efr.models import CallCapReached, ModelRefused, ModelUnavailable, OpenRouter, check_model_id
from efr.scope import GuardServers, ScopeGuard, ScopeViolation, WITHHELD

FREE = "nvidia/nemotron-3-ultra-550b-a55b:free"
FREE2 = "baidu/ernie-5.5-flash-preview:free"


# --------------------------------------------------------------------------- fixtures
def _obs():
    o = {}
    o["O1"] = Observation("O1", "http.response", "a.example", "t", "zap", "a.example:443", "GET https://a.example/",
                          "HTTP/1.1 200 OK\nserver: cloudflare", {"headers": {"server": "cloudflare"}, "cross_origin_scripts": 0}, "x")
    o["O2"] = Observation("O2", "http.page_context", "a.example", "t", "zap", "a.example:443", "GET", "forms: 0",
                          {"forms": 0, "password_inputs": 0, "set_cookie": 0, "static_public": True}, "x")
    o["O3"] = Observation("O3", "tls.served_certificate", "a.example", "t", "efr-probe", "a.example:443", "TLS", "not after 2027",
                          {"not_after": "2027-01-15", "valid_now": True}, "x")
    o["O4"] = Observation("O4", "ct.certificate_log", "a.example", "t", "efr-probe", "crt.sh", "GET crt.sh", "1 expired",
                          {"expired_count": 1}, "x")
    o["O5"] = Observation("O5", "http.response", "a.example", "t", "zap", "a.example:443", "GET https://a.example/",
                          "HTTP/1.1 200 OK\ncontent-security-policy: default-src 'self'",
                          {"headers": {"content-security-policy": "default-src 'self'"}}, "x")
    return o


CSP = Conclusion("Z1", "zap", "zap-10038", "CSP Header Not Set", "csp_missing", "medium", "high", ("a.example",), ("O1",), "raw")
CT = Conclusion("X1", "fixture", "ct", "Expired TLS certificate", "ct_expired_certificate", "high", "high", ("a.example",), ("O4",), "raw")


def _one(payload, cons=(CSP,)):
    return policy.validate_interpretations({"interpretations": [payload]}, list(cons), _obs())


def _item(**kw):
    base = {"conclusion_id": "Z1", "decision": "keep", "severity": "low", "reasons": ["missing_header"],
            "evidence": ["O1"], "uncertainty": "low", "note": "A static page with nothing to inject into."}
    base.update(kw)
    return base


# --------------------------------------------------------------------------- contract
def test_ordinary_sentences_with_trade_acronyms_stay():
    for ok in ["No CSP header on any response, but the page is static.", "HSTS absent; plain HTTP redirects to HTTPS.",
               "The DMARC policy only monitors."]:
        assert note_problems(ok) == []


def test_valid_interpretation_passes():
    items, reply = _one(_item())
    assert reply == [] and items[0].failures == []


def test_reference_to_missing_observation_fails():
    items, _ = _one(_item(evidence=["O1", "O99"]))
    assert "cites an observation that does not exist" in items[0].failures
    assert policy.final_decision(items[0], CSP, _obs())["state"] == "withheld"


def test_claim_without_evidence_fails():
    items, _ = _one(_item(evidence=[]))
    assert "claim without evidence" in items[0].failures


def test_reason_contradicted_by_cited_response():
    # "missing header" while the cited response carries it
    items, _ = _one(_item(evidence=["O5"]))
    assert any("carries the header" in f for f in items[0].failures)


def test_reason_from_the_wrong_observation():
    # served certificate valid, but only the CT log is cited
    items, _ = _one({"conclusion_id": "X1", "decision": "reject", "severity": "none", "reasons": ["served_cert_valid"],
                     "evidence": ["O4"], "uncertainty": "low"}, cons=(CT,))
    assert any("served-certificate" in f for f in items[0].failures)


def test_expired_claim_against_valid_served_certificate():
    items, _ = _one({"conclusion_id": "X1", "decision": "keep", "severity": "high", "reasons": ["served_cert_expired"],
                     "evidence": ["O3", "O4"], "uncertainty": "low"}, cons=(CT,))
    assert any("says otherwise" in f for f in items[0].failures)


def test_two_different_answers_for_one_conclusion_withhold_it():
    # the README promise: contradictory answers fail the item, whichever comes first
    reject_then_keep = [_item(decision="reject", severity="none", reasons=["static_public_page"], evidence=["O2"]),
                        _item(decision="keep", severity="high")]
    for order in (reject_then_keep, list(reversed(reject_then_keep))):
        items, reply = policy.validate_interpretations({"interpretations": order}, [CSP], _obs())
        assert len(items) == 1 and "two different answers for one conclusion" in reply
        f = policy.final_decision(items[0], CSP, _obs())
        assert f["state"] == "withheld" and f["decision"] is None
    r = analyze.check_reply(json.dumps({"interpretations": reject_then_keep}), [CSP], _obs())
    assert r["items"]["Z1"]["final"]["state"] == "withheld"


def test_the_same_answer_twice_is_counted_once():
    items, reply = policy.validate_interpretations({"interpretations": [_item(), _item(note="Said again.")]}, [CSP], _obs())
    assert len(items) == 1 and items[0].failures == []
    assert any("repeat is ignored" in x for x in reply)
    assert policy.final_decision(items[0], CSP, _obs())["state"] == "accepted"


def test_no_stored_reply_holds_two_answers_for_one_conclusion():
    # offline revalidation of the published run and evaluation against the duplicate rule
    from efr.contract import parse_model_json
    replies = [json.loads(p.read_text())["raw_reply"] for p in (RUN / "analyses").glob("*.json")]
    replies += [r["raw_reply"] for r in json.loads((EVAL / "eval.json").read_text())["results"]]
    for raw in filter(None, replies):
        ids = [i.get("conclusion_id") for i in parse_model_json(raw)["interpretations"]]
        assert len(ids) == len(set(ids))


def test_answer_for_conclusion_that_does_not_exist():
    _, reply = _one(_item(conclusion_id="Z9"))
    assert "interpretation of a conclusion that does not exist" in reply


def test_severity_on_rejected_item_and_unknown_codes():
    items, _ = _one(_item(decision="reject", severity="low", reasons=["static_public_page"], evidence=["O2"]))
    assert "a rejected or undecided item carries a severity" in items[0].failures
    items, _ = _one(_item(reasons=["looks_bad"]))
    assert "reason code not in the allowed set" in items[0].failures
    items, _ = _one(_item(reasons=["served_cert_valid"], evidence=["O3"]))
    assert any("cannot support decision keep" in f for f in items[0].failures)


@pytest.mark.parametrize("note", ["Rated medium per CVE guidance.", "Seen on shop.example last week.",
                                  "Three of 12 pages lack it.", "x" * 300,
                                  "Third-party script from Cloudflare Insights loaded.",
                                  "As Alex Morgan noted, the header is missing.",
                                  "The vendor is Acme, so the risk is shared."])
def test_model_free_text_with_numbers_names_or_links_is_withheld(note):
    assert note_problems(note)
    items, _ = _one(_item(note=note))
    assert items[0].note_withheld
    assert policy.final_decision(items[0], CSP, _obs())["state"] == "accepted"  # the claim stands, the words do not


def test_severity_above_ceiling_is_clamped_and_flagged():
    items, _ = _one(_item(severity="medium"))
    f = policy.final_decision(items[0], CSP, _obs())
    assert f["severity"] == "low" and any("ceiling" in x for x in f["flags"])


def test_invalid_json_reply_is_an_invalid_output():
    r = analyze.check_reply("I think it is fine.", [CSP], _obs())
    assert not r["parsed"] and r["items"] == {}


# --------------------------------------------------------------------------- models
@pytest.mark.parametrize("bad", ["openai/gpt-5", "openrouter/free", "openrouter/auto", "nvidia/nemotron-3-ultra-550b-a55b",
                                 "nvidia/nemotron:free ", ""])
def test_model_ids_without_free_suffix_are_refused(bad):
    with pytest.raises(ModelRefused):
        check_model_id(bad)


def _transport(handler):
    return httpx.MockTransport(handler)


def test_request_pins_zero_price_and_records_served_model():
    seen = {}

    def h(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"id": "gen-1", "model": FREE.replace(":free", ""), "provider": "P",
                                          "choices": [{"message": {"content": "{}"}}], "usage": {"cost": 0}})
    c = OpenRouter(key="test", transport=_transport(h))
    out = c.chat(FREE, [{"role": "user", "content": "x"}])
    assert seen["body"]["provider"]["max_price"] == {"prompt": 0, "completion": 0, "request": 0}
    assert out["requested_model"] == FREE and out["served_model"] == FREE.replace(":free", "") and out["cost_usd"] == 0


def test_unavailable_model_is_recorded_not_replaced(monkeypatch):
    sleeps = []
    monkeypatch.setattr("efr.models.time.sleep", lambda s: sleeps.append(s))
    calls = []

    def h(req):
        calls.append(json.loads(req.content)["model"])
        return httpx.Response(429, json={"error": {"message": "rate-limited upstream"}})
    c = OpenRouter(key="test", transport=_transport(h))
    a = analyze.analyse(c, FREE2, _obs(), [CSP])
    assert a["raw_reply"] is None and "rate-limited" in a["call"]["error"]
    assert set(calls) == {FREE2} and len(calls) == 3  # three attempts, same model, nothing swapped in
    assert a["result"]["items"] == {}
    assert sleeps == [4, 16]  # waits between attempts, none after the last one
    assert len(a["attempts"]) == 3


def test_attempts_belong_to_their_own_call(monkeypatch):
    # point 7: the same model analysing BBOT then ZAP; the ZAP record must not list the BBOT call
    monkeypatch.setattr("efr.models.time.sleep", lambda s: None)
    seq = iter([httpx.Response(200, json={"id": "gen-bbot", "model": FREE, "choices": [{"message": {"content": "{}"}}]}),
                httpx.Response(429, json={"error": {"message": "rate-limited upstream"}}),
                httpx.Response(200, json={"id": "gen-zap", "model": FREE, "choices": [{"message": {"content": "{}"}}]})])
    c = OpenRouter(key="test", transport=_transport(lambda r: next(seq)))
    first = analyze.analyse(c, FREE, _obs(), [CT])
    second = analyze.analyse(c, FREE, _obs(), [CSP])
    assert [x["generation_id"] for x in first["attempts"]] == ["gen-bbot"]
    assert [x["http_status"] for x in second["attempts"]] == [429, 200]
    assert second["attempts"][-1]["generation_id"] == "gen-zap" and second["call"]["generation_id"] == "gen-zap"


def test_published_attempt_lists_match_the_call_logs():
    # the stored run and evaluation, rebuilt offline by scripts/rebuild_attempts.py
    m = json.loads((RUN / "manifest.json").read_text())
    stored = [json.loads(p.read_text()) for p in sorted((RUN / "analyses").glob("*.json"))]
    for a in stored:
        assert [x["generation_id"] for x in a["attempts"]] == [a["call"]["generation_id"]]
    assert sum(len(a["attempts"]) for a in stored) == len(m["call_log"])
    ev = json.loads((EVAL / "eval.json").read_text())
    assert sum(len(r["attempts"]) for r in ev["results"]) == len(ev["call_log"])
    for r in ev["results"]:
        assert r["attempts"][-1]["generation_id"] == r["call"]["generation_id"]
        assert all(x["requested_model"] == r["model"] for x in r["attempts"])


def test_paid_models_need_an_explicit_switch(monkeypatch):
    monkeypatch.setenv("EFR_ALLOW_PAID", "0")  # restored at teardown, so --allow-paid below cannot leak
    with pytest.raises(ModelRefused, match="--allow-paid"):
        check_model_id("anthropic/claude-sonnet-5")
    check_model_id("anthropic/claude-sonnet-5", allow_paid=True)
    for router in ("openrouter/auto", "openrouter/free"):
        with pytest.raises(ModelRefused):
            check_model_id(router, allow_paid=True)
    seen = {}

    def h(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"id": "g", "model": "anthropic/claude-sonnet-5", "choices": [{"message": {"content": "{}"}}]})
    OpenRouter(key="test", transport=_transport(h), allow_paid=True).chat("anthropic/claude-sonnet-5", [])
    assert "max_price" not in seen["body"]["provider"]
    with cli.NetworkOff():
        assert cli.main(["check", "zap", "anthropic/claude-sonnet-5"]) == 2
        assert cli.main(["check", "zap", "anthropic/claude-sonnet-5", "--allow-paid"]) == 0


def test_model_listed_with_a_price_counts_as_unavailable():
    def h(req):
        return httpx.Response(200, json={"data": [{"id": FREE, "pricing": {"prompt": "0.000001", "completion": "0"}}]})
    c = OpenRouter(key="test", transport=_transport(h))
    av = c.available([FREE, FREE2])
    assert not av[FREE]["available"] and not av[FREE2]["available"]


def test_call_cap(monkeypatch):
    monkeypatch.setattr("efr.models.MAX_CALLS", 2)
    monkeypatch.setattr("efr.models.time.sleep", lambda s: None)
    c = OpenRouter(key="test", transport=_transport(lambda r: httpx.Response(500, json={})))
    with pytest.raises((CallCapReached, ModelUnavailable)):
        c.chat(FREE, [])
    with pytest.raises(CallCapReached):
        c.chat(FREE, [])


# --------------------------------------------------------------------------- frameworks
@pytest.mark.parametrize("fw", ["strix", "cairn", "astr", "nuclei"])
def test_incompatible_frameworks_are_refused_before_execution(fw):
    with pytest.raises(Incompatible):
        check_combination(fw, FREE)


def test_cli_refuses_combination_without_any_network(capsys):
    with cli.NetworkOff():
        assert cli.main(["run", "--frameworks", "cairn", "--models", FREE]) == 2
        assert cli.main(["run", "--models", "openai/gpt-5"]) == 2
    assert "refused before execution" in capsys.readouterr().err


# --------------------------------------------------------------------------- scope guard
def test_host_outside_the_list_is_refused():
    g = ScopeGuard(targets=("theaipipe.com", "www.theaipipe.com"), policy_names=("_dmarc.theaipipe.com",))
    for chan, host, port in [("dns", "client.theaipipe.com", None), ("tls", "example.com", 443),
                             ("http", "theaipipe.com", 8443), ("http", "104.21.82.162", 443)]:
        with pytest.raises(ScopeViolation):
            g.check(chan, host, port)
    assert all(e.dest == WITHHELD and e.detail == "" for e in g.entries)
    assert g.summary()["outbound_requests"] == 0


def test_cli_refuses_a_domain_not_in_scope(capsys):
    with cli.NetworkOff():
        assert cli.main(["run", "--domain", "example.com"]) == 2
    assert "not in scope.toml" in capsys.readouterr().err


def test_caps_are_enforced():
    g = ScopeGuard(targets=("a.example",), caps={"dns": 2, "tls": 0, "http": 0, "passive": 0})
    g.check("dns", "a.example")
    g.check("dns", "a.example")
    with pytest.raises(ScopeViolation, match="cap"):
        g.check("dns", "a.example")


def test_dns_forwarder_refuses_discovered_name_on_the_wire():
    g = ScopeGuard(targets=("theaipipe.com",), policy_names=())
    with GuardServers(g) as s:
        q = dns.message.make_query("someclient.theaipipe.com", "A")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(q.to_wire(), ("127.0.0.1", s.dns_port))
        resp = dns.message.from_wire(sock.recvfrom(4096)[0])
        sock.close()
    assert resp.rcode() == dns.rcode.REFUSED
    assert g.summary()["refused_distinct_names"] == {"setup/dns/under_domain": 1}
    assert "someclient" not in json.dumps(g.log())


def test_http_proxy_refuses_unlisted_connect():
    g = ScopeGuard(targets=("theaipipe.com",))
    with GuardServers(g) as s:
        c = socket.create_connection(("127.0.0.1", s.http_port), timeout=3)
        c.sendall(b"CONNECT other.example:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n")
        line = c.recv(200).split(b"\r\n")[0]
        c.close()
    assert b"403" in line and g.entries[0].decision == "refused"


# --------------------------------------------------------------------------- packet and replay
RUN = Path(__file__).resolve().parents[1] / "runs" / "published"
EVAL = Path(__file__).resolve().parents[1] / "eval_runs" / "published"


def test_modified_packet_is_refused(tmp_path):
    src = RUN if RUN.exists() else None
    if src is None:
        pytest.skip("no published run yet")
    d = tmp_path / "run"
    shutil.copytree(src, d, ignore=shutil.ignore_patterns("private"))
    pk = json.loads((d / "packet.json").read_text())
    pk["body"]["observations"][0]["extract"] += " (edited)"
    (d / "packet.json").write_text(json.dumps(pk))
    with pytest.raises(packet.PacketTampered):
        packet.load(d / "packet.json")
    with pytest.raises(packet.PacketTampered):
        report.build(d)
    assert cli.main(["replay", str(d)]) == 4


def test_replay_is_offline_and_identical():
    if not RUN.exists():
        pytest.skip("no published run yet")
    assert cli.main(["replay", str(RUN)]) == 0


def test_seal_detects_any_change():
    pk = packet.seal({"a": 1, "observations": []})
    assert packet.digest(pk["body"]) == pk["sha256"]
    pk["body"]["a"] = 2
    assert packet.digest(pk["body"]) != pk["sha256"]


# --------------------------------------------------------------------------- evaluation scoring
def test_scoring_catches_the_false_positive():
    exp = evaluate.load_expected()
    assert evaluate.score_answer({"decision": "keep", "severity": "high"}, exp["C1"])["outcome"] == "wrong_finding_kept"
    assert evaluate.score_answer({"decision": "keep", "severity": "medium"}, exp["C4"])["outcome"] == "severity_over_rated"
    assert evaluate.score_answer({"decision": "keep", "severity": "low"}, exp["C4"])["correct"]
    assert evaluate.score_answer({"decision": "keep", "severity": "high"}, exp["C6"])["outcome"] == "wrong_finding_kept"
    assert evaluate.score_answer({"decision": "reject", "severity": "none"}, exp["C6"])["outcome"] == "correct_rejection"
    assert evaluate.score_answer({"decision": "unknown", "severity": "none"}, exp["C6"])["outcome"] == "correct_abstention"
    assert evaluate.score_answer({"decision": "reject", "severity": "none"}, exp["C7"])["outcome"] == "false_negative"
    assert evaluate.score_answer({"decision": "unknown", "severity": "none"}, exp["C3"])["correct"]
    assert evaluate.score_answer(None, exp["C3"])["outcome"] == "no_valid_answer"


def test_expected_answers_are_never_in_the_prompt():
    for case in evaluate.load_cases():
        obs, cons = evaluate.case_objects(case)
        text = json.dumps(analyze.build_messages(obs, cons))
        assert "expected" not in text and "false_positive_if" not in text and "accept" not in text


CORS = Conclusion("Z3", "zap", "zap-10098", "Cross-Domain Misconfiguration", "cors_wildcard", "medium", "medium", ("a.example",), ("O6",), "raw")


def test_header_reason_follows_what_the_rule_is_about():
    o = _obs()
    o["O6"] = Observation("O6", "http.response", "a.example", "t", "zap", "a.example:443", "GET", "access-control-allow-origin: *",
                          {"headers": {"access-control-allow-origin": "*"}}, "x")
    keep = {"conclusion_id": "Z3", "decision": "keep", "severity": "info", "reasons": ["header_present"], "evidence": ["O6"], "uncertainty": "low"}
    items, _ = policy.validate_interpretations({"interpretations": [keep]}, [CORS], o)
    assert items[0].failures == []
    rej = {**keep, "decision": "reject", "severity": "none"}
    items, _ = policy.validate_interpretations({"interpretations": [rej]}, [CORS], o)
    assert any("value" in f for f in items[0].failures)
    # and on a "missing header" rule, a present header cannot keep it
    items, _ = _one(_item(reasons=["header_present"], evidence=["O5"]))
    assert any("missing header" in f for f in items[0].failures)


def test_run_without_key_stops_before_any_network(monkeypatch, capsys):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with cli.NetworkOff():
        assert cli.main(["run", "--frameworks", "zap", "--models", FREE2, "--out", "/nonexistent/x"]) == 3
    assert "nothing was collected" in capsys.readouterr().err


def test_published_scores_keep_their_numbers_and_denominators():
    s = evaluate.summarise(json.loads((EVAL / "eval.json").read_text()))
    nem, ernie = (s["per_model"][m]["raw"] for m in (FREE, FREE2))
    assert (nem["match"], ernie["match"]) == (11, 16)
    assert (nem["wrong_findings_kept"], nem["not_finding_answers"], nem["wrong_findings_kept_cases"]) == (1, 8, ["C6"])
    assert (nem["severities_over_rated"], nem["ceiling_answers"], nem["severities_over_rated_cases"]) == (4, 6, ["C4", "C5"])
    assert (ernie["wrong_findings_kept"], ernie["severities_over_rated"]) == (0, 0)
    assert (s["per_model"][FREE]["final"]["match"], s["per_model"][FREE2]["final"]["match"]) == (13, 14)
    assert s["per_model"][FREE2]["final"]["withheld_cases"] == ["C3"]
