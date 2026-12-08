"""Output formats: JSON, SARIF 2.1.0 (GitHub code scanning) and Markdown."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .frameworks import CSF, csf_function_counts
from .rules import RULES, TENETS, Finding, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error",
    Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note",
}
_SECURITY_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                   Severity.LOW: "3.0", Severity.INFO: "0.0"}


def summary_dicts(findings: list[dict]) -> dict:
    by_sev = Counter(f["severity"] for f in findings)
    by_tenet: Counter = Counter()
    for f in findings:
        for t in f["nist_800_207_tenets"]:
            by_tenet[t] += 1
    return {
        "total": len(findings),
        "by_severity": {s.value: by_sev.get(s.value, 0) for s in Severity},
        "by_source": dict(Counter(f.get("source", "aws") for f in findings)),
        "by_rule": dict(Counter(f["rule_id"] for f in findings)),
        "by_nist_800_207_tenet": {str(k): by_tenet[k] for k in sorted(by_tenet)},
        "by_nist_csf_function": csf_function_counts(findings),
    }


def summary(findings: list[Finding]) -> dict:
    return summary_dicts([f.to_dict() for f in findings])


def to_json(findings: list[Finding], warnings: list[str], principals: int,
            sources: list[str] | None = None) -> str:
    from .analysis import posture
    out = {
        "tool": "ztlens", "version": __version__,
        "sources": sources or ["aws"],
        "subjects_by_source": {(sources or ["aws"])[0]: principals} if len(sources or ["aws"]) == 1 else {},
        "principals_analyzed": principals,
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
        "warnings": warnings,
    }
    out["posture"] = posture(out)
    return json.dumps(out, indent=2)


def to_sarif(findings: list[Finding], source_file: str = "iam-authorization-details.json") -> str:
    from . import gha, k8s, osv, vuln  # noqa: F401  (register every rule in the SARIF driver)
    rules = [{
        "id": r.id,
        "name": r.title.replace(" ", ""),
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.description},
        "help": {"text": r.remediation},
        "properties": {
            "tags": ["security", r.source, "zero-trust"]
            + [f"NIST-800-207-T{t}" for t in r.tenets] + [f"NIST-800-53-{c}" for c in r.nist_800_53]
            + [f"NIST-CSF-{c}" for c in CSF.get(r.id, ())],
            "security-severity": _SECURITY_SCORE[r.severity],
        },
    } for r in RULES.values()]
    results = [{
        "ruleId": f.rule.id,
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message}. Evidence: {'; '.join(f.evidence)}"},
        "locations": [{
            "physicalLocation": {"artifactLocation": {"uri": source_file},
                                 "region": {"startLine": 1}},
            "logicalLocations": [{"fullyQualifiedName": f.principal, "kind": "principal" if f.rule.source != "vulnerability" else "component"}],
        }],
        "partialFingerprints": {"ztlens/v1": f"{f.rule.id}:{f.principal}:{f.message}"},
        "properties": {"security-severity": _SECURITY_SCORE[f.severity]},
    } for f in findings]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ztlens", "version": __version__,
                "informationUri": "https://github.com/OfiliBukunmi/ztlens",
                "rules": rules,
            }},
            "results": results,
        }],
    }, indent=2)


def to_markdown(findings: list[Finding], warnings: list[str], principals: int,
                sources: list[str] | None = None) -> str:
    s = summary(findings)
    lines = ["# ztlens Zero Trust report", "",
             f"Sources: {', '.join(sources or ['aws'])}. Subjects analyzed: **{principals}**. "
             f"Findings: **{s['total']}**.", "",
             "| Severity | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in s["by_severity"].items() if v]
    lines += ["", "## Findings by NIST SP 800-207 tenet", ""]
    for t, n in s["by_nist_800_207_tenet"].items():
        lines.append(f"- Tenet {t} ({TENETS[int(t)]}): {n}")
    lines += ["", "## Findings by NIST CSF 2.0 function", ""]
    lines += [f"- {k}: {v}" for k, v in s["by_nist_csf_function"].items() if v]
    lines += ["", "## Findings", ""]
    for f in findings:
        lines.append(f"### [{f.severity.value.upper()}] {f.rule.id} {f.rule.title}")
        lines.append(f"- Principal: `{f.principal}`")
        lines.append(f"- {f.message}")
        for e in f.evidence:
            lines.append(f"  - {e}")
        d = f.to_dict()
        ex = d.get("explanation") or {}
        if ex.get("plain"):
            lines.append(f"- **What this means:** {ex['plain']}")
        if ex.get("impact"):
            lines.append(f"- **Why it matters:** {ex['impact']}")
        lines.append(f"- Fix: {f.rule.remediation}")
        for i, step in enumerate(ex.get("steps", []), 1):
            lines.append(f"  {i}. {step}")
        if ex.get("example"):
            lines += ["", "  ```", *("  " + l for l in ex["example"].splitlines()), "  ```", ""]
        if d.get("incident_response"):
            lines.append(f"- Incident response: {d['incident_response']}")
        lines.append(f"- Mappings: NIST 800-207 tenets {', '.join(map(str, f.rule.tenets))}; "
                     f"CSF 2.0 {', '.join(d['nist_csf_2'])}; 800-53 {', '.join(f.rule.nist_800_53)}"
                     + ("; SP 800-207A workload identity" if d["nist_800_207a"] else ""))
        lines.append("")
    if warnings:
        lines += ["## Warnings", ""] + [f"- {w}" for w in warnings]
    return "\n".join(lines) + "\n"
