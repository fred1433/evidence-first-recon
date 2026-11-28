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
n = next(iter(pm.values()))["answers"] if pm else 0


def compare(title, key, denom_key=None):
    vals = {labels[m]: (v["raw"][key], v["raw"][denom_key] if denom_key else n) for m, v in pm.items()}
    (a, (va, da)), (b, (vb, db)) = list(vals.items())
    if va == vb:
        return f"{title}: a tie, {va} of {da} each."
    return f"{title}: {a} {va} of {da}, {b} {vb} of {db}."


if len(pm) == 2:
    verdict = " ".join([compare("Decision and severity match", "match"),
                        compare("Wrong findings kept", "wrong_findings_kept", "not_finding_answers"),
                        compare("Severities over-rated on a real finding", "severities_over_rated", "ceiling_answers")])
else:
    verdict = "Only one model answered; no comparison is drawn."

# Shown next to the expected answer. expected.json itself is not edited: it is the file committed
# before the first evaluation call, and the expected decisions and severities are unchanged.
WHY_REWORDED = {
    "C7": {"text": "A false negative if rejected, undecided or rated info: receivers are not asked to reject or "
                   "quarantine mail that fails DMARC.",
           "note": "Explanation reworded on 28 Nov 2026: the committed file says \"spoofed mail is not blocked\", "
                   "which p=none does not prove (receivers may still apply their own rules). The expected answer is unchanged."},
}
REVISIONS = [
    {"date": "Revised 28 Nov 2026, offline, from the same stored replies",
     "text": "the single \"false positives\" line (Nemotron 3 Ultra 5 of 16, ERNIE 5.5 Flash 0 of 16) is split into "
             "wrong findings kept (1 of 8 and 0 of 8) and severities over-rated on a real finding (4 of 6 and 0 of 6); "
             "\"correct\" is renamed \"decision and severity match\" (11 and 16 of 16, unchanged); a C6 rejection is "
             "labelled a correct rejection, not a correct abstention. No model reply, expected answer or other count changed."},
]
report_sha = (run / "report.sha256").read_text().strip()
FIRST_REPORT = "1aecee19afe074f8"
report_revision = ("" if report_sha.startswith(FIRST_REPORT) else
                   f"First published as {FIRST_REPORT}; rebuilt offline on 28 Nov 2026 after wording fixes in "
                   "code-written labels (demo policy ceiling, execution policy, what was not tested). "
                   "The packet and every model reply are unchanged.")

data = {
    "cases": evaluate.load_cases(),
    "expected": evaluate.load_expected(),
    "summary": summary,
    "commit": {"sha": commit[0] if commit else "",
               "date": (datetime.fromisoformat(commit[1]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                        if len(commit) > 1 else "")},
    "first_eval_call": datetime.fromisoformat(first_call).astimezone(timezone.utc).strftime("%H:%M UTC"),
    "calls": raw["calls"], "cost_usd": raw["cost_usd"], "key_usage_delta_usd": raw["key_usage_delta_usd"],
    "verdict": verdict,
    "why_reworded": WHY_REWORDED,
    "revisions": REVISIONS,
    "report_sha256": report_sha,
    "report_revision": report_revision,
}
(out / "eval.json").write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
print("site/data written:", verdict)
