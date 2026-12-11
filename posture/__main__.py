"""python -m posture <command>

  summarise  Prowler compliance CSVs -> results/scans/<date>-<label>.json (no identifiers)
  history    append a summary to results/history.csv
  merge      combine per-account summaries (weekly CI job) into one scan file
  chart      before/after chart (and trend chart if history has 2+ dates)
  chart-trend  trend chart from history.csv
  register   validate registers/risk-register.yml and write registers/risk-register.md
  done       check the definition of done against the latest scan
  lint       fail if any tracked text file holds an account ID, email, IP or key
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys
from pathlib import Path

from . import register as reg
from .prowler_csv import read_rows
from .redact import scan_tree
from .summary import combine, summarise_account

ROOT = Path(__file__).resolve().parent.parent
# The weekly job writes into the scan-history branch checkout instead of results/.
RESULTS = Path(os.environ.get("POSTURE_RESULTS", ROOT / "results")).resolve()
REGISTER = ROOT / "registers" / "risk-register.yml"


def cmd_summarise(args) -> int:
    accounts = {}
    framework = None
    for spec in args.scan:
        alias, _, path = spec.partition("=")
        if alias not in reg.ACCOUNTS or not path:
            print(f"use ACCOUNT=path with ACCOUNT in {reg.ACCOUNTS}: {spec}", file=sys.stderr)
            return 2
        rows = read_rows(Path(path))
        if not rows:
            print(f"{alias}: no rows in {path}", file=sys.stderr)
            return 1
        if len({r.account_id for r in rows if r.account_id}) > 1:  # manual rows have none
            print(f"{alias}: more than one account in {path}", file=sys.stderr)
            return 1
        framework = framework or Path(path).stem.split("_", 1)[-1]
        accounts[alias] = summarise_account(rows)

    scan = {
        "date": args.date,
        "label": args.label,
        "framework": args.framework or framework,
        "prowler": args.prowler_version,
        "regions": args.regions,
        "organisation": combine(accounts),
        "accounts": accounts,
    }
    out = _write_scan(scan)
    print(f"wrote {_rel(out)}: organisation pass rate {scan['organisation']['pass_rate']}%")
    for alias, s in accounts.items():
        print(f"  {alias}: {s['pass_rate']}% ({s['requirements']['pass']} pass, {s['requirements']['fail']} fail, {s['requirements']['manual']} manual)")
    return 0


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _write_scan(scan: dict) -> Path:
    RESULTS.joinpath("scans").mkdir(parents=True, exist_ok=True)
    out = RESULTS / "scans" / f"{scan['date']}-{scan['label']}.json"
    out.write_text(json.dumps(scan, indent=2) + "\n", encoding="utf-8")
    return out


def cmd_merge(args) -> int:
    parts = [_load(p) for p in args.summaries]
    accounts = {}
    for part in parts:
        for alias, summary in part["accounts"].items():
            if alias in accounts:
                print(f"{alias} appears twice", file=sys.stderr)
                return 1
            accounts[alias] = summary
    first = parts[0]
    scan = {**first, "label": args.label, "organisation": combine(accounts), "accounts": dict(sorted(accounts.items()))}
    out = _write_scan(scan)
    print(f"wrote {_rel(out)}: {len(accounts)} accounts, organisation pass rate {scan['organisation']['pass_rate']}%")
    return 0


def cmd_chart_trend(args) -> int:
    from .chart import trend

    print(f"wrote {_rel(trend(RESULTS / 'history.csv', RESULTS / 'trend.png'))}")
    return 0


def _load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_history(args) -> int:
    scan = _load(args.summary)
    path = RESULTS / "history.csv"
    new = not path.exists()
    existing = set()
    if not new:
        with path.open(encoding="utf-8") as fh:
            existing = {(r["date"], r["label"], r["account"]) for r in csv.DictReader(fh)}
    with path.open("a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        if new:
            w.writerow(["date", "label", "account", "pass", "fail", "manual", "pass_rate"])
        for alias, s in list(scan["accounts"].items()) + [("organisation", None)]:
            if (scan["date"], scan["label"], alias) in existing:
                continue
            if s is None:
                o = scan["organisation"]
                w.writerow([scan["date"], scan["label"], alias, o["pass"], o["fail"], "", o["pass_rate"]])
            else:
                q = s["requirements"]
                w.writerow([scan["date"], scan["label"], alias, q["pass"], q["fail"], q["manual"], s["pass_rate"]])
    print(f"updated {_rel(path)}")
    return 0


def cmd_chart(args) -> int:
    from .chart import before_after, trend

    out = before_after(_load(args.before), _load(args.after), RESULTS / "before-after.png")
    print(f"wrote {_rel(out)}")
    history = RESULTS / "history.csv"
    if history.exists():
        with history.open(encoding="utf-8") as fh:
            dates = {r["date"] for r in csv.DictReader(fh)}
        if len(dates) >= 2:
            print(f"wrote {_rel(trend(history, RESULTS / 'trend.png'))}")
    return 0


def cmd_register(args) -> int:
    risks = reg.load(REGISTER)
    errors = reg.validate(risks)
    for e in errors:
        print(f"register: {e}", file=sys.stderr)
    if errors:
        return 1
    out = REGISTER.with_suffix(".md")
    out.write_text(reg.render_markdown(risks), encoding="utf-8")
    print(f"{len(risks)} risks valid; wrote {out.relative_to(ROOT)}")
    return 0


def cmd_done(args) -> int:
    risks = reg.load(REGISTER)
    errors = reg.validate(risks)
    problems = errors + reg.check_done(risks, _load(args.latest), _load(args.before) if args.before else None)
    for p in problems:
        print(f"not done: {p}", file=sys.stderr)
    if not problems:
        print("definition of done met: every remaining failure is accepted or scheduled")
    return 1 if problems else 0


def cmd_lint(args) -> int:
    leaks = scan_tree(Path(args.path) if args.path else ROOT)
    for path, kind, value in leaks:
        print(f"{path}: {kind} {value[:4]}...", file=sys.stderr)
    if not leaks:
        print("lint: no identifiers found")
    return 1 if leaks else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="posture")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("summarise")
    s.add_argument("scan", nargs="+", help="ACCOUNT=path/to/prowler_compliance.csv (mgmt, dev, prod)")
    s.add_argument("--label", required=True, help="before, after, weekly ...")
    s.add_argument("--date", default=dt.date.today().isoformat())
    s.add_argument("--framework")
    s.add_argument("--prowler-version", default="")
    s.add_argument("--regions", nargs="*", default=["ap-southeast-2"])
    s.set_defaults(func=cmd_summarise)

    s = sub.add_parser("history")
    s.add_argument("summary")
    s.set_defaults(func=cmd_history)

    s = sub.add_parser("merge")
    s.add_argument("summaries", nargs="+")
    s.add_argument("--label", required=True)
    s.set_defaults(func=cmd_merge)

    s = sub.add_parser("chart-trend")
    s.set_defaults(func=cmd_chart_trend)

    s = sub.add_parser("chart")
    s.add_argument("before")
    s.add_argument("after")
    s.set_defaults(func=cmd_chart)

    s = sub.add_parser("register")
    s.set_defaults(func=cmd_register)

    s = sub.add_parser("done")
    s.add_argument("latest")
    s.add_argument("--before")
    s.set_defaults(func=cmd_done)

    s = sub.add_parser("lint")
    s.add_argument("path", nargs="?")
    s.set_defaults(func=cmd_lint)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
