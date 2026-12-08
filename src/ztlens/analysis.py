"""Posture scoring and change over time across all ztlens sources.

Score (0-100, higher is better) is a transparent heuristic, not a standard:

    risk points = sum of severity weights over findings
                  (critical 10, high 5, medium 2, low 0.5, info 0)
    score       = 100 * max(0, 1 - risk points / (10 * subjects analyzed))

i.e. an environment averaging one critical finding per subject scores 0. When a report
covers several sources, each source is scored on its own subjects and the overall score is
the average of the source scores, so a large dependency tree cannot dilute a critical
Kubernetes or CI/CD problem. The same
formula is applied per source and per NIST SP 800-207 tenet so teams can see where
posture is weakest. ``trend`` compares successive reports by finding fingerprint to
list new, resolved and persisting findings.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict

WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}


def fingerprint(f: dict) -> str:
    raw = f"{f['rule_id']}|{f['principal']}|{f['message']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _score(points: float, subjects: int) -> float:
    return round(100 * max(0.0, 1 - points / (10 * max(subjects, 1))), 1)


def posture(report: dict) -> dict:
    findings = report.get("findings", [])
    subjects = report.get("principals_analyzed", 0) or len({f["principal"] for f in findings}) or 1
    points = sum(WEIGHTS[f["severity"]] for f in findings)
    by_source: dict[str, float] = defaultdict(float)
    by_tenet: dict[str, float] = defaultdict(float)
    for f in findings:
        by_source[f.get("source", "aws")] += WEIGHTS[f["severity"]]
        for t in f["nist_800_207_tenets"]:
            by_tenet[str(t)] += WEIGHTS[f["severity"]]
    sbs = report.get("subjects_by_source") or {}
    source_scores = {src: _score(by_source.get(src, 0.0), n) for src, n in sbs.items()}
    overall = (round(sum(source_scores.values()) / len(source_scores), 1)
               if len(source_scores) > 1 else _score(points, subjects))
    top = sorted(findings, key=lambda f: -WEIGHTS[f["severity"]])
    hot: dict[str, float] = defaultdict(float)
    for f in findings:
        hot[f["principal"]] += WEIGHTS[f["severity"]]
    return {
        "score": overall,
        "score_by_source": source_scores,
        "risk_points": points,
        "subjects": subjects,
        "risk_points_by_source": dict(by_source),
        "risk_points_by_tenet": dict(sorted(by_tenet.items())),
        "riskiest_subjects": [{"subject": k, "risk_points": v}
                              for k, v in sorted(hot.items(), key=lambda kv: -kv[1])[:10]],
        "top_findings": [fingerprint(f) for f in top[:10]],
    }


def trend(reports: list[tuple[str, dict]]) -> dict:
    """reports: [(label, report)] oldest first."""
    timeline = []
    for label, r in reports:
        p = posture(r)
        timeline.append({"label": label, "score": p["score"], "risk_points": p["risk_points"],
                         "findings": len(r.get("findings", [])),
                         "by_severity": r.get("summary", {}).get("by_severity", {})})
    changes = {}
    if len(reports) >= 2:
        old = {fingerprint(f): f for f in reports[-2][1].get("findings", [])}
        new = {fingerprint(f): f for f in reports[-1][1].get("findings", [])}
        changes = {
            "new": [new[k] for k in new.keys() - old.keys()],
            "resolved": [old[k] for k in old.keys() - new.keys()],
            "persisting": len(new.keys() & old.keys()),
        }
    return {"timeline": timeline, "latest_changes": changes}
