"""ztlens: Zero Trust analysis across cloud IAM, Kubernetes RBAC and public vulnerability data.

  ztlens aws      --iam auth.json [--org org.json] [--requirements req.json]   (alias: scan)
  ztlens k8s      rbac.json|manifests.yaml [...]
  ztlens gha      .github/workflows/ | repo-root | workflow.yml [...]
  ztlens deps     sbom.cdx.json|requirements.txt|package-lock.json [--osv-cache F]
  ztlens vulns    trivy.json|grype.json|sbom.cdx.json|cves.txt [--kev F] [--epss F] [--nvd]
  ztlens merge    report1.json report2.json ... [--history old.json ...]
  ztlens trend    old.json ... new.json   (posture score, new and resolved findings)
  ztlens plan     report.json            (fix-first plan ranked by posture-score gain)
  ztlens history  report.json --history h.json --label 2026-12-14
  ztlens explain  --iam auth.json [--org org.json] --principal NAME --action svc:Action
  ztlens org-diff --iam auth.json --before old.json --after new.json [--requirements ...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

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


def cmd_gha(args) -> int:
    from .gha import load_workflows, run_gha
    workflows, warnings = load_workflows(args.inputs)
    extra = {}
    if args.kev:
        from .threatintel import actions_from_kev
        from .vuln import load_kev
        extra = actions_from_kev(load_kev(args.kev))
    findings = run_gha(workflows, extra)
    return _emit(args, findings, warnings, len(workflows), args.inputs[0], ["github-actions"])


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


def _kev_epss(args, cves, warnings):
    from .vuln import fetch_epss, load_epss_file, load_kev
    kev = load_kev(args.kev, offline=args.offline)
    if args.epss:
        return kev, load_epss_file(args.epss)
    if args.offline:
        warnings.append("EPSS skipped (--offline without --epss)")
        return kev, {}
    try:
        return kev, fetch_epss(sorted(cves))
    except Exception as exc:
        warnings.append(f"EPSS lookup failed: {exc}")
        return kev, {}


def cmd_deps(args) -> int:
    from .osv import parse_dependencies, query_osv, remaining_findings, to_vulns
    from .vuln import enrich, prioritize
    packages = []
    for path in args.inputs:
        packages += parse_dependencies(path)
    warnings: list[str] = []
    if args.osv_cache:
        cached = load_json(args.osv_cache)
        for p in packages:
            p.advisories = cached.get(p.purl, [])
    elif args.offline:
        raise SystemExit("--offline needs --osv-cache FILE for dependency advisories")
    else:
        query_osv(packages)
    vulns, meta = to_vulns(packages)
    kev, epss = _kev_epss(args, {v.cve for v in vulns if v.cve.startswith("CVE-")}, warnings)
    enrich(vulns, kev, epss)
    findings = prioritize(vulns, args.epss_threshold)
    for f in findings:
        cve = f.evidence[0].split(": ", 1)[1]
        name, _, ver = f.principal.rpartition("@")
        m = meta.get(f"{cve}|{name}|{ver}", {})
        if m.get("osv_id"):
            f.evidence.insert(1, f"advisory: {m['osv_id']}")
        if m.get("fixed"):
            f.evidence.append("fixed in: " + ", ".join(m["fixed"]))
    done = {(f.evidence[0].split(": ", 1)[1], f.principal) for f in findings}
    findings += remaining_findings(vulns, meta, done)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule.id, f.principal))
    return _emit(args, findings, warnings, len(packages), args.inputs[0], ["dependencies"])


def cmd_trend(args) -> int:
    from .analysis import trend
    reports = [(p, load_json(p)) for p in args.inputs]
    t = trend(reports)
    if args.format == "markdown":
        lines = ["# ztlens posture trend", "", "| Report | Score | Risk points | Findings |",
                 "|---|---|---|---|"]
        lines += [f"| {r['label']} | {r['score']} | {r['risk_points']} | {r['findings']} |"
                  for r in t["timeline"]]
        ch = t["latest_changes"]
        if ch:
            lines += ["", f"Since the previous report: **{len(ch['new'])}** new, "
                      f"**{len(ch['resolved'])}** resolved, **{ch['persisting']}** persisting.", ""]
            for title, key in (("New", "new"), ("Resolved", "resolved")):
                if ch[key]:
                    lines += [f"## {title}", ""] + [
                        f"- [{f['severity']}] {f['rule_id']} `{f['principal']}`: {f['message']}"
                        for f in ch[key]] + [""]
        _write("\n".join(lines), args.output)
    else:
        _write(json.dumps(t, indent=2), args.output)
    return 0


def _subjects_by_source(reports: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in reports:
        by = r.get("subjects_by_source") or (
            {r["sources"][0]: r.get("principals_analyzed", 0)} if len(r.get("sources", [])) == 1 else {})
        for k, v in by.items():
            out[k] = out.get(k, 0) + v
    return out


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
        "subjects_by_source": _subjects_by_source(reports),
        "summary": summary_dicts(findings),
        "findings": findings,
        "warnings": [w for r in reports for w in r.get("warnings", [])],
    }
    from .analysis import posture, trend
    merged["posture"] = posture(merged)
    if args.history:
        hist = [(p, load_json(p)) for p in args.history] + [("current", merged)]
        merged["trend"] = trend(hist)["timeline"]
    _write(json.dumps(merged, indent=2), args.output)
    return 0


def cmd_plan(args) -> int:
    from .analysis import fix_plan
    plan = fix_plan(load_json(args.report), top=args.top)
    if args.format == "json":
        _write(json.dumps(plan, indent=2), args.output)
        return 0
    lines = ["# ztlens fix-first plan", "",
             f"Current posture score: **{plan['score']}/100**. After these {len(plan['steps'])} of "
             f"{plan['actions_total']} actions: **{plan['score_after_plan']}/100**.", "",
             "| # | Action | Findings | Gain | Score after | How |", "|---|---|---|---|---|---|"]
    for i, s in enumerate(plan["steps"], 1):
        lines.append(f"| {i} | {s['action']} | {s['findings']} ({s['worst_severity']}) | +{s['score_gain']} | "
                     f"{s['score_after']} | {s['how'].replace('|', '/')} |")
    _write("\n".join(lines) + "\n", args.output)
    return 0


def cmd_history(args) -> int:
    from .analysis import snapshot
    path = Path(args.history)
    hist = json.loads(path.read_text()) if path.exists() else {"runs": []}
    prev = hist["runs"][-1] if hist["runs"] else None
    snap = {"label": args.label, **snapshot(load_json(args.report), prev)}
    if prev:
        prev.pop("fingerprints", None)  # only the latest run keeps them
    hist["runs"].append(snap)
    path.write_text(json.dumps(hist, indent=1) + "\n")
    print(json.dumps({k: v for k, v in snap.items() if k != "fingerprints"}))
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

    g = sub.add_parser("gha", help="GitHub Actions workflow security")
    g.add_argument("inputs", nargs="+", help="workflow files, a workflows folder or a repo root")
    g.add_argument("--kev", help="KEV catalog JSON: also flag any GitHub Action it lists")
    common(g)
    g.set_defaults(func=cmd_gha)

    v = sub.add_parser("vulns", help="Prioritize CVEs with CISA KEV, FIRST EPSS and NVD")
    v.add_argument("inputs", nargs="+", help="Trivy/Grype JSON, CycloneDX SBOM or CVE list")
    v.add_argument("--kev", help="local KEV catalog JSON (default: download and cache)")
    v.add_argument("--epss", help="local EPSS file (API JSON or CSV[.gz]); default: API")
    v.add_argument("--epss-threshold", type=float, default=0.1)
    v.add_argument("--nvd", action="store_true", help="look up missing CVSS scores in NVD")
    v.add_argument("--offline", action="store_true", help="never use the network")
    common(v)
    v.set_defaults(func=cmd_vulns)

    dp = sub.add_parser("deps", help="Open-source dependency advisories from OSV.dev + KEV/EPSS")
    dp.add_argument("inputs", nargs="+", help="CycloneDX/SPDX SBOM, requirements.txt, package-lock.json")
    dp.add_argument("--osv-cache", help="JSON map of purl -> OSV advisories (offline/reproducible runs)")
    dp.add_argument("--kev")
    dp.add_argument("--epss")
    dp.add_argument("--epss-threshold", type=float, default=0.1)
    dp.add_argument("--offline", action="store_true")
    common(dp)
    dp.set_defaults(func=cmd_deps)

    m = sub.add_parser("merge", help="Combine JSON reports from several sources")
    m.add_argument("inputs", nargs="+")
    m.add_argument("--history", nargs="*", help="earlier merged reports, oldest first")
    m.add_argument("--output", "-o")

    t = sub.add_parser("trend", help="Score and compare reports over time")
    t.add_argument("inputs", nargs="+", help="reports, oldest first")
    t.add_argument("--format", choices=["json", "markdown"], default="markdown")
    t.add_argument("--output", "-o")
    t.set_defaults(func=cmd_trend)
    m.set_defaults(func=cmd_merge)

    pl = sub.add_parser("plan", help="Fix-first plan: remediation actions ranked by score gain")
    pl.add_argument("report", help="JSON report from any ztlens command or merge")
    pl.add_argument("--top", type=int, default=10)
    pl.add_argument("--format", choices=["markdown", "json"], default="markdown")
    pl.add_argument("-o", "--output")
    pl.set_defaults(func=cmd_plan)

    h = sub.add_parser("history", help="Append a scan summary to a posture history file")
    h.add_argument("report")
    h.add_argument("--history", required=True, help="history JSON file (created if missing)")
    h.add_argument("--label", required=True, help="label for this run, e.g. a date")
    h.set_defaults(func=cmd_history)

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
