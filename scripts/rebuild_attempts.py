"""Rebuild the per-call attempt lists of a stored run and evaluation from their call logs, offline.

Before 28 November 2026, analyze.py filled `attempts` by filtering the client's log by model, so a
call's list could include earlier calls of the same model (the BBOT call showed up under ZAP). The
call log in manifest.json / eval.json was always complete and in order; this script cuts it again,
call by call, in the order the calls were made: each call owns the log entries up to and including
its own generation id. Nothing is sent anywhere; model replies are not touched.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from efr import report  # noqa: E402


def cut(log, calls):
    out, i = [], 0
    for call in calls:
        gid = call.get("generation_id")
        j = i
        if gid:
            while j < len(log) and log[j].get("generation_id") != gid:
                j += 1
            if j == len(log):
                raise SystemExit(f"generation {gid} not found in the call log after entry {i}")
            out.append(log[i:j + 1])
            i = j + 1
        else:  # a call that never succeeded owns its failed attempts, up to the next success
            while j < len(log) and log[j].get("http_status") != 200:
                j += 1
            out.append(log[i:j])
            i = j
    if i != len(log):
        raise SystemExit(f"{len(log) - i} log entries left over")
    return out


def run(run_dir: Path) -> None:
    m = json.loads((run_dir / "manifest.json").read_text())
    order = [(fw, mod) for fw in m["frameworks"] for mod in m["models"]]
    paths = [report.analysis_path(run_dir, fw, mod) for fw, mod in order if report.analysis_path(run_dir, fw, mod).exists()]
    docs = [json.loads(p.read_text()) for p in paths]
    for p, d, att in zip(paths, docs, cut(m["call_log"], [d["call"] for d in docs])):
        d["attempts"] = att
        p.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n")
        print(f"{p.name}: {len(att)} attempt(s)")


def evaluation(ev_dir: Path) -> None:
    p = ev_dir / "eval.json"
    ev = json.loads(p.read_text())
    for r, att in zip(ev["results"], cut(ev["call_log"], [r["call"] for r in ev["results"]])):
        r["attempts"] = att
    p.write_text(json.dumps(ev, indent=1, ensure_ascii=False) + "\n")
    n = [len(r["attempts"]) for r in ev["results"]]
    print(f"eval.json: {len(n)} answers, {sum(n)} attempts, {sum(1 for x in n if x > 1)} answers needed more than one")


if __name__ == "__main__":
    run(ROOT / "runs" / "published")
    evaluation(ROOT / "eval_runs" / "published")
