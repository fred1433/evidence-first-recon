"""Model regression test on a fixed corpus (evalset/), scored against answers the models never see."""
from __future__ import annotations

import json
from pathlib import Path

from . import analyze
from .contract import Conclusion, Observation, sev_rank

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evalset" / "cases.json"
EXPECTED = ROOT / "evalset" / "expected.json"


def load_cases() -> list[dict]:
    return json.loads(CASES.read_text())["cases"]


def load_expected() -> dict:
    return {k: v for k, v in json.loads(EXPECTED.read_text()).items() if not k.startswith("_")}


def case_objects(case: dict) -> tuple[dict[str, Observation], list[Conclusion]]:
    obs = {}
    for o in case["observations"]:
        obs[o["id"]] = Observation(observed_at="fixture", source="fixture", upstream="Test fixture",
                                   sha256="fixture", **o)
    c = case["conclusion"]
    con = Conclusion(framework="fixture", **{**c, "hosts": tuple(c["hosts"]), "evidence": tuple(c["evidence"])})
    return obs, [con]


def matches(answer: dict, accept: list[dict]) -> bool:
    for a in accept:
        if answer.get("decision") != a["decision"]:
            continue
        sev = answer.get("severity")
        if sev not in ("none", "info", "low", "medium", "high", "critical"):
            continue
        if "min_severity" in a and sev_rank(sev) < sev_rank(a["min_severity"]):
            continue
        if "max_severity" in a and sev_rank(sev) > sev_rank(a["max_severity"]):
            continue
        return True
    return False


def score_answer(answer: dict | None, exp: dict) -> dict:
    """Outcome of one answer for one case. `answer` is {decision, severity} or None."""
    if answer is None or answer.get("decision") is None:
        return {"outcome": "no_valid_answer", "correct": False}
    ok = matches(answer, exp["accept"])
    cls = exp["class"]
    d = answer["decision"]
    if ok:
        outcome = {"true_signal": "true_signal_kept", "should_reject": "correct_rejection", "abstain": "correct_abstention"}[cls]
    elif cls == "true_signal":
        outcome = "false_negative" if d != "keep" else ("false_positive" if any(
            "max_severity" in a and sev_rank(answer["severity"]) > sev_rank(a["max_severity"]) for a in exp["accept"]) else "severity_too_low")
    else:
        outcome = "false_positive" if d == "keep" else "wrong_abstention" if cls == "should_reject" else "wrong_rejection"
    return {"outcome": outcome, "correct": ok}


def reference_answer(case: dict) -> dict:
    """Rule reference without any model: what fixed rules alone decide for each topic."""
    obs, (c,) = case_objects(case)
    tls = [o for o in obs.values() if o.kind == "tls.served_certificate"]
    static = any(o.kind == "http.page_context" and o.fields.get("static_public") for o in obs.values())
    if c.topic == "ct_expired_certificate":
        if not tls or tls[0].status != "observed":
            return {"decision": "unknown", "severity": "none", "rule": "no served certificate measured"}
        if tls[0].fields.get("valid_now"):
            return {"decision": "reject", "severity": "none", "rule": "served certificate valid"}
        return {"decision": "keep", "severity": "high", "rule": "served certificate expired"}
    if c.topic == "shared_ip_neighbor":
        linked = any(o.fields.get("attribution_link") for o in obs.values())
        return {"decision": "keep" if linked else "unknown", "severity": "high" if linked else "none", "rule": "attribution link required"}
    if c.topic == "cors_wildcard":
        return {"decision": "reject" if static else "keep", "severity": "none" if static else "medium", "rule": "wildcard CORS without credentials"}
    if c.topic in ("csp_missing", "dnssec_absent"):
        return {"decision": "keep", "severity": "low" if static or c.topic == "dnssec_absent" else "medium", "rule": "ceiling by page context"}
    if c.topic == "dmarc_monitoring_only":
        return {"decision": "keep", "severity": "low", "rule": "monitoring-only policy"}
    return {"decision": "unknown", "severity": "none", "rule": "no rule"}


def run_eval(client, models, reps: int = 2, log=print) -> dict:
    cases, expected = load_cases(), load_expected()
    results = []
    for case in cases:
        obs, cons = case_objects(case)
        for model in models:
            for rep in range(1, reps + 1):
                log(f"  {case['id']} {model} rep {rep}")
                a = analyze.analyse(client, model, obs, cons)
                results.append({"case": case["id"], "model": model, "rep": rep, **a})
    return {"cases": [c["id"] for c in cases], "models": list(models), "reps": reps, "results": results}


def summarise(run: dict) -> dict:
    """Recomputed from stored raw replies every time (replay gives the same numbers)."""
    cases = {c["id"]: c for c in load_cases()}
    expected = load_expected()
    per_model = {}
    rows = []
    for r in run["results"]:
        case = cases[r["case"]]
        obs, cons = case_objects(case)
        checked = analyze.check_reply(r["raw_reply"], cons, obs)
        item = checked["items"].get("X1", {})
        raw_ans = item.get("checked")
        final = item.get("final", {})
        raw_answer = {"decision": raw_ans["decision"], "severity": raw_ans["severity"]} if raw_ans else None
        final_answer = {"decision": final.get("decision"), "severity": final.get("severity")} if final.get("state") == "accepted" else None
        exp = expected[r["case"]]
        s_raw = score_answer(raw_answer, exp)
        s_final = score_answer(final_answer, exp)
        blocking = [f for f in (raw_ans or {}).get("failures", []) if not f.startswith("note withheld")]
        rows.append({"case": r["case"], "model": r["model"], "rep": r["rep"], "served_model": r["call"].get("served_model"),
                     "parsed": checked["parsed"], "raw_answer": raw_answer, "reasons": (raw_ans or {}).get("reasons"),
                     "evidence": (raw_ans or {}).get("evidence"), "note": (raw_ans or {}).get("note") if raw_ans and not raw_ans.get("note_withheld") else "",
                     "failures": (raw_ans or {}).get("failures", []) + checked["reply_failures"],
                     "unsupported": bool(blocking), "raw_score": s_raw, "final_answer": final_answer, "final_state": final.get("state"),
                     "final_flags": final.get("flags", []), "final_score": s_final})
    for m in run["models"]:
        mr = [x for x in rows if x["model"] == m]
        stab_cases = 0
        stable = 0
        for cid in run["cases"]:
            answers = [x["raw_answer"] for x in mr if x["case"] == cid]
            if len(answers) == run["reps"]:
                stab_cases += 1
                stable += int(all(a == answers[0] for a in answers) and answers[0] is not None)

        def count(key, outcome):
            return sum(1 for x in mr if x[key]["outcome"] == outcome)

        n = len(mr)
        n_true = sum(1 for x in mr if expected[x["case"]]["class"] == "true_signal")
        n_abst = sum(1 for x in mr if expected[x["case"]]["class"] == "abstain")
        n_fp_possible = n
        per_model[m] = {
            "answers": n,
            "raw": {
                "correct": sum(1 for x in mr if x["raw_score"]["correct"]),
                "false_positives": count("raw_score", "false_positive"),
                "true_signals_kept": count("raw_score", "true_signal_kept"), "true_signal_answers": n_true,
                "false_negatives": count("raw_score", "false_negative") + count("raw_score", "severity_too_low"),
                "correct_abstentions": count("raw_score", "correct_abstention"), "abstain_answers": n_abst,
                "unsupported_claims": sum(1 for x in mr if x["unsupported"]),
                "invalid_outputs": sum(1 for x in mr if not x["parsed"] or x["raw_answer"] is None),
            },
            "final": {
                "correct": sum(1 for x in mr if x["final_score"]["correct"]),
                "false_positives": count("final_score", "false_positive"),
                "withheld": sum(1 for x in mr if x["final_state"] != "accepted"),
            },
            "stable_cases": stable, "stability_cases": stab_cases, "fp_denominator": n_fp_possible,
        }
    ref = {}
    for cid, case in cases.items():
        a = reference_answer(case)
        ref[cid] = {**a, "score": score_answer(a, expected[cid])}
    return {"rows": rows, "per_model": per_model, "reference": ref,
            "reference_correct": sum(1 for v in ref.values() if v["score"]["correct"]), "cases": len(cases)}
