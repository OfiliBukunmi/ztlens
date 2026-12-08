"""ztlens: Zero Trust analysis across cloud IAM, Kubernetes RBAC and public vulnerability data.

  ztlens aws      --iam auth.json [--org org.json] [--requirements req.json]   (alias: scan)
  ztlens k8s      rbac.json|manifests.yaml [...]
  ztlens vulns    trivy.json|grype.json|sbom.cdx.json|cves.txt [--kev F] [--epss F] [--nvd]
  ztlens merge    report1.json report2.json ...   (one combined report for the dashboard)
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


def _emit(args, findings, warnings, n, source_file, sources) -> int:
    findings = [f for f in findings if f.rule.id not in set(args.disable or [])]
    if args.format == "sarif":
        text = to_sarif(findings, source_file)
    elif args.format == "markdown":
        text = to_markdown(findings, warnings, n, sources)
    else:
        text = to_json(findings, warnings, n, sources)
    _write(text, args.output)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    threshold = Severity(args.fail_on).rank if args.fail_on != "none" else 99
    return 1 if any(f.severity.rank >= threshold for f in findings) else 0


def cmd_scan(args) -> int:
    inv = load_inventory(load_json(args.iam), _opt_json(args.org))
    findings = run_all(inv, _opt_json(args.requirements))
    return _emit(args, findings, inv.warnings, len(inv.principals), args.iam, ["aws"])


def cmd_k8s(args) -> int:
    from .k8s import load_rbac, run_k8s
    subjects, warnings = load_rbac(args.inputs)
    findings = run_k8s(subjects, args.include_system)
    return _emit(args, findings, warnings, len(subjects), args.inputs[0], ["kubernetes"])


def cmd_vulns(args) -> int:
    from .vuln import enrich, fetch_epss, load_epss_file, load_kev, parse_scan, prioritize
    vulns = []
    for path in args.inputs:
        vulns += parse_scan(path)
    kev = load_kev(args.kev, offline=args.offline)
    warnings: list[str] = []
    if args.epss:
        epss = load_epss_file(args.epss)
    elif args.offline:
        epss = {}
        warnings.append("EPSS skipped (--offline without --epss)")
    else:
        try:
            epss = fetch_epss(sorted({v.cve for v in vulns}))
        except Exception as exc:
            epss = {}
            warnings.append(f"EPSS lookup failed: {exc}")
    enrich(vulns, kev, epss, use_nvd=args.nvd and not args.offline)
    findings = prioritize(vulns, args.epss_threshold)
    return _emit(args, findings, warnings, len(vulns), args.inputs[0], ["vulnerability"])


def cmd_merge(args) -> int:
    reports = [load_json(p) for p in args.inputs]
    findings = [f for r in reports for f in r.get("findings", [])]
    order = ["critical", "high", "medium", "low", "info"]
    findings.sort(key=lambda f: (order.index(f["severity"]), f["rule_id"], f["principal"]))
    from .report import summary_dicts
    merged = {
        "tool": "ztlens", "version": __version__,
        "sources": sorted({s for r in reports for s in r.get("sources", ["aws"])}),
        "principals_analyzed": sum(r.get("principals_analyzed", 0) for r in reports),
        "summary": summary_dicts(findings),
        "findings": findings,
        "warnings": [w for r in reports for w in r.get("warnings", [])],
    }
    _write(json.dumps(merged, indent=2), args.output)
    return 0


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

    def common(p):
        p.add_argument("--format", choices=["json", "sarif", "markdown"], default="json")
        p.add_argument("--output", "-o")
        p.add_argument("--disable", action="append", help="rule id to skip (repeatable)")
        p.add_argument("--fail-on", default="high",
                       choices=["critical", "high", "medium", "low", "info", "none"])

    s = sub.add_parser("aws", aliases=["scan"], help="AWS IAM + SCP effective-permission checks")
    s.add_argument("--iam", required=True, help="output of aws iam get-account-authorization-details")
    s.add_argument("--org", help="SCP/RCP layers file (ztlens format)")
    s.add_argument("--requirements", help="workload required-access file")
    common(s)
    s.set_defaults(func=cmd_scan)

    k = sub.add_parser("k8s", help="Kubernetes RBAC checks")
    k.add_argument("inputs", nargs="+", help="kubectl -o json export or RBAC manifests")
    k.add_argument("--include-system", action="store_true",
                   help="also report built-in system: subjects and kube-* namespaces")
    common(k)
    k.set_defaults(func=cmd_k8s)

    v = sub.add_parser("vulns", help="Prioritize CVEs with CISA KEV, FIRST EPSS and NVD")
    v.add_argument("inputs", nargs="+", help="Trivy/Grype JSON, CycloneDX SBOM or CVE list")
    v.add_argument("--kev", help="local KEV catalog JSON (default: download and cache)")
    v.add_argument("--epss", help="local EPSS file (API JSON or CSV[.gz]); default: API")
    v.add_argument("--epss-threshold", type=float, default=0.1)
    v.add_argument("--nvd", action="store_true", help="look up missing CVSS scores in NVD")
    v.add_argument("--offline", action="store_true", help="never use the network")
    common(v)
    v.set_defaults(func=cmd_vulns)

    m = sub.add_parser("merge", help="Combine JSON reports from several sources")
    m.add_argument("inputs", nargs="+")
    m.add_argument("--output", "-o")
    m.set_defaults(func=cmd_merge)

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
