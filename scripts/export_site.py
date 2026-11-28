"""Copy the published run and evaluation into site/data/ for the static page.

site/data/run.json is byte-identical to runs/published/report.json, so the page shows
exactly what `efr replay runs/published` rebuilds.
"""
import json
from datetime import datetime, timezone
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from efr import evaluate, report  # noqa: E402

run = ROOT / "runs" / "published"
ev = ROOT / "eval_runs" / "published"
out = ROOT / "site" / "data"
out.mkdir(parents=True, exist_ok=True)
shutil.copyfile(run / "report.json", out / "run.json")

summary = json.loads((ev / "summary.json").read_text())
raw = json.loads((ev / "eval.json").read_text())
commit = subprocess.run(["git", "log", "-1", "--format=%h|%cI", "--", "evalset/expected.json"], cwd=ROOT,
                        capture_output=True, text=True).stdout.strip().split("|")
first_call = min(c["started_at"] for c in raw["call_log"])

pm = summary["per_model"]
labels = {m: report.MODEL_LABELS.get(m, m) for m in pm}
fps = {labels[m]: v["raw"]["false_positives"] for m, v in pm.items()}
cor = {labels[m]: v["raw"]["correct"] for m, v in pm.items()}
n = next(iter(pm.values()))["answers"] if pm else 0
names = list(fps)
if len(names) == 2:
    a, b = names
    fp_line = (f"False positives: a tie, {fps[a]} of {n} each." if fps[a] == fps[b] else
               f"False positives: {a} {fps[a]} of {n}, {b} {fps[b]} of {n}.")
    cor_line = (f"Correct answers: a tie, {cor[a]} of {n} each." if cor[a] == cor[b] else
                f"Correct answers: {a} {cor[a]} of {n}, {b} {cor[b]} of {n}.")
    verdict = f"{fp_line} {cor_line}"
else:
    verdict = "Only one model answered; no comparison is drawn."

data = {
    "cases": evaluate.load_cases(),
    "expected": evaluate.load_expected(),
    "summary": summary,
    "commit": {"sha": commit[0] if commit else "",
               "date": (datetime.fromisoformat(commit[1]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                        if len(commit) > 1 else "")},
    "first_model_call": first_call,
    "calls": raw["calls"], "cost_usd": raw["cost_usd"], "key_usage_delta_usd": raw["key_usage_delta_usd"],
    "verdict": verdict,
}
(out / "eval.json").write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
print("site/data written:", verdict)
