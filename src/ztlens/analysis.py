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


# Findings derived from another source's subjects are scored with that source
# (KEV/EPSS findings raised by `ztlens deps` describe the same packages).
SCORE_PARENT = {"vulnerability": "dependencies"}


def _score_source(f: dict, sbs: dict) -> str:
    src = f.get("source", "aws")
    if src not in sbs and SCORE_PARENT.get(src) in sbs:
        return SCORE_PARENT[src]
    return src


def _score(points: float, subjects: int) -> float:
    return round(100 * max(0.0, 1 - points / (10 * max(subjects, 1))), 1)


def posture(report: dict) -> dict:
    findings = report.get("findings", [])
    subjects = report.get("principals_analyzed", 0) or len({f["principal"] for f in findings}) or 1
    points = sum(WEIGHTS[f["severity"]] for f in findings)
    by_source: dict[str, float] = defaultdict(float)
    by_tenet: dict[str, float] = defaultdict(float)
    sbs = report.get("subjects_by_source") or {}
    for f in findings:
        by_source[_score_source(f, sbs)] += WEIGHTS[f["severity"]]
        for t in f["nist_800_207_tenets"]:
            by_tenet[str(t)] += WEIGHTS[f["severity"]]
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


def overall_score(findings: list[dict], report: dict) -> float:
    """Posture score of ``report`` if it contained only ``findings``."""
    return posture({**report, "findings": findings})["score"]


def _action(f: dict) -> tuple[str, str]:
    """Group findings into one remediation action: a package upgrade or a rule-wide fix."""
    if f.get("source") in ("dependencies", "vulnerability"):
        return f"upgrade:{f['principal']}", f"Upgrade {f['principal']}"
    return f"rule:{f['rule_id']}", f"{f['rule_id']}: {f.get('title', '')}".strip()


URGENT_RULES = {"VUL001", "GHA007"}  # known exploited / compromised: fix first (CISA BOD 22-01)


def _ver(v: str):
    v = v.strip()
    if not v or not all(part.isdigit() for part in v.split(".")):
        return None  # skip pre-releases, commit hashes and ranges
    return tuple(int(x) for x in v.split("."))


def _target_version(findings: list[dict]) -> str | None:
    """Smallest stable version that fixes every advisory in the group, if known."""
    target = None
    current = _ver(findings[0]["principal"].rsplit("@", 1)[-1]) if "@" in findings[0]["principal"] else None
    for f in findings:
        fixed = [e.split(":", 1)[1] for e in f.get("evidence", []) if e.startswith("fixed in:")]
        cands = sorted(v for v in (_ver(x) for x in (fixed[0].split(",") if fixed else [])) if v and (not current or v > current))
        if cands and (target is None or cands[0] > target):
            target = cands[0]
    return ".".join(map(str, target)) if target else None


def fix_plan(report: dict, top: int = 10) -> dict:
    """Rank remediation actions by how much each raises the posture score.

    Findings are grouped into actions (upgrade one package, or apply one rule's fix
    everywhere it fires). Actions are ordered by their individual score gain, then the
    cumulative score after each step is recomputed exactly. Actions that remove a known
    exploited vulnerability or a compromised action always come first, as CISA BOD 22-01 asks.
    """
    findings = report.get("findings", [])
    base = overall_score(findings, report)
    groups: dict[str, dict] = {}
    for f in findings:
        key, title = _action(f)
        g = groups.setdefault(key, {"action": title, "findings": [], "subjects": set()})
        g["findings"].append(f)
        g["subjects"].add(f["principal"])
    ranked = []
    for key, g in groups.items():
        ids = {id(f) for f in g["findings"]}
        gain = overall_score([f for f in findings if id(f) not in ids], report) - base
        urgent = any(f["rule_id"] in URGENT_RULES for f in g["findings"])
        ranked.append((urgent, gain, sum(WEIGHTS[f["severity"]] for f in g["findings"]), key, g))
    ranked.sort(key=lambda t: (not t[0], -t[1], -t[2], t[3]))
    remaining, steps = list(findings), []
    for urgent, gain, points, key, g in ranked[:top]:
        ids = {id(f) for f in g["findings"]}
        remaining = [f for f in remaining if id(f) not in ids]
        worst = max(g["findings"], key=lambda f: WEIGHTS[f["severity"]])
        target = _target_version(g["findings"]) if key.startswith("upgrade:") else None
        n_adv = len(g["findings"])
        how = (f"Upgrade to {target} or later; that release fixes the {n_adv} advisories found. " if target else
               "") + worst.get("remediation", "")
        steps.append({
            "action": g["action"], "key": key, "source": worst.get("source", "aws"),
            "how": how, "urgent": urgent,
            "findings": len(g["findings"]), "subjects": len(g["subjects"]),
            "risk_points": points, "worst_severity": worst["severity"],
            "score_gain": round(gain, 1), "score_after": overall_score(remaining, report),
        })
    return {"score": base, "actions_total": len(groups), "steps": steps,
            "score_after_plan": steps[-1]["score_after"] if steps else base}


def snapshot(report: dict, previous: dict | None = None) -> dict:
    """Compact, comparable summary of one scan for a posture history file."""
    p = posture(report)
    fps = sorted({fingerprint(f) for f in report.get("findings", [])})
    prev = set(previous.get("fingerprints", [])) if previous else None
    exploited = [f for f in report.get("findings", []) if f["rule_id"] in ("VUL001", "GHA007")]
    return {
        "score": p["score"], "score_by_source": p["score_by_source"],
        "findings": len(report.get("findings", [])),
        "by_severity": report.get("summary", {}).get("by_severity", {}),
        "risk_points_by_source": p["risk_points_by_source"],
        "known_exploited": len(exploited),
        "new": len(set(fps) - prev) if prev is not None else None,
        "resolved": len(prev - set(fps)) if prev is not None else None,
        "fingerprints": fps,
    }
