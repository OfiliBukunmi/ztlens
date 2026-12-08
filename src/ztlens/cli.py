"""Command line interface.

  ztlens scan     --iam auth.json [--org org.json] [--requirements req.json] [--format ...]
  ztlens explain  --iam auth.json [--org org.json] --principal NAME --action svc:Action
  ztlens org-diff --iam auth.json --before old.json --after new.json [--requirements ...]
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .diff import org_diff
from .evaluator import evaluate
from .loader import load_inventory, load_json
from .report import to_json, to_markdown, to_sarif
from .rules import Severity, run_all


def _opt_json(path):
    return load_json(path) if path else None


def _write(text: str, out: str | None) -> None:
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def cmd_scan(args) -> int:
    inv = load_inventory(load_json(args.iam), _opt_json(args.org))
    findings = run_all(inv, _opt_json(args.requirements), set(args.disable or []))
    n = len(inv.principals)
    if args.format == "sarif":
        text = to_sarif(findings, args.iam)
    elif args.format == "markdown":
        text = to_markdown(findings, inv.warnings, n)
    else:
        text = to_json(findings, inv.warnings, n)
    _write(text, args.output)
    for w in inv.warnings:
        print(f"warning: {w}", file=sys.stderr)
    threshold = Severity(args.fail_on).rank if args.fail_on != "none" else 99
    return 1 if any(f.severity.rank >= threshold for f in findings) else 0


def cmd_explain(args) -> int:
    inv = load_inventory(load_json(args.iam), _opt_json(args.org))
    p = inv.by_name(args.principal)
    if p is None:
        print(f"unknown principal: {args.principal}", file=sys.stderr)
        return 2
    d = evaluate(p.context, args.action, args.resource)
    print(json.dumps({
        "principal": p.arn, "action": d.action, "resource": d.resource or "*",
        "decision": d.outcome.value, "reason": d.reason, "blocking_gate": d.blocking_gate,
        "resource_scope": d.resource_scope, "notes": d.notes,
    }, indent=2))
    return 0 if d.outcome.permits else 1


def cmd_org_diff(args) -> int:
    changes = org_diff(load_json(args.iam), load_json(args.before), load_json(args.after),
                       _opt_json(args.requirements))
    if args.format == "markdown":
        breaks = [c for c in changes if c.kind == "breaks"]
        opens = [c for c in changes if c.kind == "opens"]
        lines = ["# ztlens guardrail change impact", "",
                 f"**{len(breaks)}** access paths would be removed and **{len(opens)}** added. "
                 f"**{sum(c.required for c in breaks)}** removals break a declared workload "
                 "requirement.", ""]
        for title, group in (("Access removed (possible outage)", breaks),
                             ("Access added (possible exposure)", opens)):
            if group:
                lines += [f"## {title}", "", "| Principal | Action | Before | After | Declared requirement |",
                          "|---|---|---|---|---|"]
                lines += [f"| `{c.principal}` | `{c.action}` | {c.before} | {c.after} | "
                          f"{'**yes**' if c.required else ''} |" for c in group]
                lines.append("")
        _write("\n".join(lines), args.output)
    else:
        _write(json.dumps({"changes": [c.to_dict() for c in changes]}, indent=2), args.output)
    return 1 if args.fail_on_break and any(c.kind == "breaks" for c in changes) else 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ztlens", description=__doc__.splitlines()[0] if __doc__ else "")
    ap.add_argument("--version", action="version", version=f"ztlens {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Run Zero Trust checks on effective permissions")
    s.add_argument("--iam", required=True, help="output of aws iam get-account-authorization-details")
    s.add_argument("--org", help="SCP/RCP layers file (ztlens format)")
    s.add_argument("--requirements", help="workload required-access file")
    s.add_argument("--format", choices=["json", "sarif", "markdown"], default="json")
    s.add_argument("--output", "-o")
    s.add_argument("--disable", action="append", help="rule id to skip (repeatable)")
    s.add_argument("--fail-on", default="high",
                   choices=["critical", "high", "medium", "low", "info", "none"])
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("explain", help="Explain one access decision")
    e.add_argument("--iam", required=True)
    e.add_argument("--org")
    e.add_argument("--principal", required=True, help="name or ARN")
    e.add_argument("--action", required=True)
    e.add_argument("--resource")
    e.set_defaults(func=cmd_explain)

    d = sub.add_parser("org-diff", help="Impact of an SCP/RCP change before you deploy it")
    d.add_argument("--iam", required=True)
    d.add_argument("--before", required=True)
    d.add_argument("--after", required=True)
    d.add_argument("--requirements")
    d.add_argument("--format", choices=["json", "markdown"], default="markdown")
    d.add_argument("--output", "-o")
    d.add_argument("--fail-on-break", action="store_true")
    d.set_defaults(func=cmd_org_diff)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
