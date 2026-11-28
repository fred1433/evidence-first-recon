"""efr: run, replay, eval.

  efr run                      collect once (BBOT + ZAP + own TLS/CT checks), then 2 frameworks x 2 models
  efr analyse --run DIR ...    analyse an existing packet with another model; never collects again
  efr replay DIR               rebuild the report from stored files, with the network switched off
  efr eval                     8 fixed cases x 2 models x 2 repetitions; `--replay DIR` re-scores offline
  efr frameworks               registry, and which combinations are refused before execution
  efr check FRAMEWORK MODEL    ask whether a combination would run
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import analyze, evaluate, packet, report
from .frameworks import REGISTRY, Incompatible, check_combination
from .models import DEFAULT_MODELS, ModelRefused, ModelUnavailable, OpenRouter, check_model_id
from .scope import ScopeViolation

ROOT = Path(__file__).resolve().parents[1]
SCOPE_FILE = ROOT / "scope.toml"


def load_scope() -> tuple:
    data = tomllib.loads(SCOPE_FILE.read_text())
    hosts = tuple(h.lower() for h in data["hosts"])
    if not hosts:
        raise SystemExit("scope.toml lists no host")
    return hosts


class NetworkOff:
    """Context manager that makes any socket connection fail: proof that replay is offline."""

    def __enter__(self):
        self._orig = socket.socket.connect, socket.create_connection, socket.getaddrinfo

        def refuse(*a, **k):
            raise OSError("network is switched off during replay")

        socket.socket.connect = refuse
        socket.create_connection = refuse
        socket.getaddrinfo = refuse
        return self

    def __exit__(self, *exc):
        socket.socket.connect, socket.create_connection, socket.getaddrinfo = self._orig


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%MZ")


def _write_analysis(run_dir: Path, fw: str, model: str, pk_sha: str, a: dict) -> None:
    p = report.analysis_path(run_dir, fw, model)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"framework": fw, "model": model, "packet_sha256": pk_sha, **a}, indent=1, ensure_ascii=False) + "\n")


def cmd_run(args) -> int:
    hosts = load_scope()
    if args.domain and args.domain.lower() not in hosts:
        raise ScopeViolation(f"{args.domain} is not in scope.toml; nothing was sent")
    frameworks, models = args.frameworks, args.models
    # every combination is decided before anything executes
    for fw in frameworks:
        for m in models:
            check_combination(fw, m)
    run_dir = Path(args.out or ROOT / "runs" / _stamp())
    client = OpenRouter()
    availability = client.available(models)
    usage_before = client.key_usage()
    print(f"models at launch: {json.dumps(availability)}")
    if args.packet:
        pk = packet.load(Path(args.packet))
        run_dir.mkdir(parents=True, exist_ok=True)
        packet.write(pk, run_dir / "packet.json")
        print(f"reusing packet {pk['sha256'][:12]} (no collection)")
    else:
        print(f"collecting {', '.join(hosts)} into {run_dir}")
        from .collect import collect
        pk = collect(run_dir, hosts)
        s = pk["body"]["network"]["summary"]
        print(f"packet {pk['sha256'][:12]}: {s['outbound_requests']} outbound requests, {s['active_probes']} active probes, {s['refused']} refused")
    obs = packet.observations(pk)
    skipped = {}
    for fw in frameworks:
        cons = packet.conclusions(pk, fw)
        for m in models:
            if not availability[m]["available"]:
                skipped[f"{fw}|{m}"] = f"model unavailable at launch: {availability[m]['why']}"
                print(f"  {fw} x {m}: skipped ({skipped[f'{fw}|{m}']})")
                continue
            print(f"  {fw} x {m}: analysing {len(cons)} conclusions")
            a = analyze.analyse(client, m, obs, cons)
            _write_analysis(run_dir, fw, m, pk["sha256"], a)
    usage_after = client.key_usage()
    manifest = {"run_id": run_dir.name, "packet_sha256": pk["sha256"], "frameworks": frameworks, "models": models,
                "availability": availability, "skipped": skipped, "calls": client.calls,
                "cost_usd": round(sum(x.get("cost_usd") or 0 for x in client.log), 6),
                "key_usage_delta_usd": round((usage_after or 0) - (usage_before or 0), 6), "call_log": client.log}
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    rep = report.build(run_dir)
    sha = report.write(run_dir, rep)
    print(f"report {sha[:12]}  calls {client.calls}  cost ${manifest['cost_usd']}  key usage delta ${manifest['key_usage_delta_usd']}")
    return 0


def cmd_analyse(args) -> int:
    run_dir = Path(args.run)
    manifest = json.loads((run_dir / "manifest.json").read_text())
    check_combination(args.framework, args.model)
    pk = packet.load(run_dir / "packet.json", manifest["packet_sha256"])
    client = OpenRouter()
    if not client.available([args.model])[args.model]["available"]:
        print(f"{args.model}: unavailable now; nothing written")
        return 3
    a = analyze.analyse(client, args.model, packet.observations(pk), packet.conclusions(pk, args.framework))
    _write_analysis(run_dir, args.framework, args.model, pk["sha256"], a)
    if args.model not in manifest["models"]:
        manifest["models"].append(args.model)
    manifest["calls"] = manifest.get("calls", 0) + client.calls
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    sha = report.write(run_dir, report.build(run_dir))
    print(f"analysed packet {pk['sha256'][:12]} with {args.model}; collection not repeated; report rebuilt {sha[:12]}")
    return 0


def cmd_replay(args) -> int:
    run_dir = Path(args.run)
    stored = (run_dir / "report.sha256").read_text().strip()
    with NetworkOff():
        rep = report.build(run_dir)
    sha = packet.digest(rep)
    same = sha == stored
    print(f"packet  {rep['packet_sha256']}  verified")
    print(f"report  stored {stored[:16]}  rebuilt {sha[:16]}  {'identical' if same else 'DIFFERENT'}")
    print("network was switched off for the whole replay")
    return 0 if same else 1


def cmd_eval(args) -> int:
    if args.replay:
        d = Path(args.replay)
        with NetworkOff():
            summary = evaluate.summarise(json.loads((d / "eval.json").read_text()))
        stored = json.loads((d / "summary.json").read_text())
        same = packet.digest(summary) == packet.digest(stored)
        _print_eval(summary)
        print(f"re-scored offline: {'identical to stored summary' if same else 'DIFFERENT from stored summary'}")
        return 0 if same else 1
    for m in args.models:
        check_model_id(m)
    if args.reps < 1:
        raise SystemExit("--reps must be at least 1")
    client = OpenRouter()
    availability = client.available(args.models)
    models = [m for m in args.models if availability[m]["available"]]
    for m in args.models:
        if m not in models:
            print(f"{m}: unavailable at launch ({availability[m]['why']}); evaluated without it")
    usage_before = client.key_usage()
    run = evaluate.run_eval(client, models, reps=args.reps)
    usage_after = client.key_usage()
    run.update({"availability": availability, "calls": client.calls, "call_log": client.log,
                "cost_usd": round(sum(x.get("cost_usd") or 0 for x in client.log), 6),
                "key_usage_delta_usd": round((usage_after or 0) - (usage_before or 0), 6)})
    d = Path(args.out or ROOT / "eval_runs" / _stamp())
    d.mkdir(parents=True, exist_ok=True)
    (d / "eval.json").write_text(json.dumps(run, indent=1, ensure_ascii=False) + "\n")
    summary = evaluate.summarise(run)
    (d / "summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False) + "\n")
    _print_eval(summary)
    print(f"calls {client.calls}  cost ${run['cost_usd']}  key usage delta ${run['key_usage_delta_usd']}  saved in {d}")
    return 0


def _print_eval(s: dict) -> None:
    for m, v in s["per_model"].items():
        r = v["raw"]
        print(f"{m}\n  decision and severity match {r['match']}/{v['answers']}  "
              f"wrong finding kept {r['wrong_findings_kept']}/{r['not_finding_answers']}  "
              f"severity over-rated on a real finding {r['severities_over_rated']}/{r['ceiling_answers']}\n  "
              f"true signals kept {r['true_signals_kept']}/{r['true_signal_answers']}  false negatives {r['false_negatives']}/{r['true_signal_answers']}  "
              f"unsettled claims not kept {r['unsettled_not_kept']}/{r['abstain_answers']}\n  unsupported claims {r['unsupported_claims']}/{v['answers']}  "
              f"invalid outputs {r['invalid_outputs']}/{v['answers']}  stable {v['stable_cases']}/{v['stability_cases']} cases\n  "
              f"after guardrails: match {v['final']['match']}/{v['answers']}, wrong finding kept {v['final']['wrong_findings_kept']}, "
              f"over-rated {v['final']['severities_over_rated']}, withheld {v['final']['withheld']}")
    print(f"rule reference (no model): {s['reference_correct']}/{s['cases']} cases")


def cmd_frameworks(args) -> int:
    for k, e in REGISTRY.items():
        state = "runs" if e["runs"] else "refused before execution"
        print(f"{k:6} {e['name']:6} {state:26} {e['repo'] or 'repository not identified'}  {e['version'] or ''}")
        print(f"       model: {e['model_binding']}")
    return 0


def cmd_check(args) -> int:
    try:
        fw = check_combination(args.framework, args.model)
    except Incompatible as exc:
        print(f"refused: {exc}")
        return 2
    print(f"accepted: {fw['name']} collects, {args.model} analyses the packet; no network until `efr run`")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="efr", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="collect and analyse")
    r.add_argument("--domain", help="must be the apex listed in scope.toml")
    r.add_argument("--frameworks", nargs="+", default=["bbot", "zap"])
    r.add_argument("--models", nargs="+", default=list(DEFAULT_MODELS))
    r.add_argument("--packet", help="reuse an existing packet instead of collecting")
    r.add_argument("--out")
    a = sub.add_parser("analyse", help="analyse an existing run's packet with one framework/model")
    a.add_argument("--run", required=True)
    a.add_argument("--framework", required=True)
    a.add_argument("--model", required=True)
    rp = sub.add_parser("replay", help="rebuild the report offline and compare")
    rp.add_argument("run")
    e = sub.add_parser("eval", help="model regression test")
    e.add_argument("--models", nargs="+", default=list(DEFAULT_MODELS))
    e.add_argument("--reps", type=int, default=2)
    e.add_argument("--replay")
    e.add_argument("--out")
    sub.add_parser("frameworks", help="list frameworks")
    c = sub.add_parser("check", help="would this combination run?")
    c.add_argument("framework")
    c.add_argument("model")
    for sp in (r, a, e, c):
        sp.add_argument("--allow-paid", action="store_true",
                        help="lift this demo's cost lock (':free' ids only, max price 0) for any OpenRouter model id")
    args = p.parse_args(argv)
    if getattr(args, "allow_paid", False):
        os.environ["EFR_ALLOW_PAID"] = "1"
    handlers = {"run": cmd_run, "analyse": cmd_analyse, "replay": cmd_replay, "eval": cmd_eval,
                "frameworks": cmd_frameworks, "check": cmd_check}
    try:
        return handlers[args.cmd](args)
    except (Incompatible, ModelRefused) as exc:
        print(f"refused before execution: {exc}", file=sys.stderr)
        return 2
    except ScopeViolation as exc:
        print(f"scope: {exc}", file=sys.stderr)
        return 2
    except ModelUnavailable as exc:
        print(f"model access: {exc}; nothing was collected or sent", file=sys.stderr)
        return 3
    except packet.PacketTampered as exc:
        print(f"packet: {exc}", file=sys.stderr)
        return 4
    except FileNotFoundError as exc:
        print(f"missing file: {exc.filename}", file=sys.stderr)
        return 5


if __name__ == "__main__":
    sys.exit(main())
