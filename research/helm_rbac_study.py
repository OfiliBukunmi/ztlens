"""Empirical study: RBAC over-privilege in public Helm charts.

Samples the most-starred Helm charts on Artifact Hub, renders each with its default
values (`helm template`), runs `ztlens k8s` on the output, and writes:

  research/out/helm_charts.csv     one row per chart
  research/out/helm_summary.json   aggregate statistics
  research/out/helm_summary.md     human-readable summary

Usage: python research/helm_rbac_study.py --limit 300
Requires: helm 3 on PATH, network access, ztlens installed.
Method notes: default values only; charts that fail to render are recorded, not dropped.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

API = "https://artifacthub.io/api/v1/packages/search?kind=0&sort=stars&limit=60&offset={offset}"
OUT = Path("research/out")
RULES = ["K8S001", "K8S002", "K8S003", "K8S004", "K8S005", "K8S006", "K8S007"]


def get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "ztlens-research"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def sample(limit: int) -> list[dict]:
    pkgs: list[dict] = []
    offset = 0
    while len(pkgs) < limit:
        page = get_json(API.format(offset=offset)).get("packages", [])
        if not page:
            break
        pkgs += page
        offset += 60
        time.sleep(1)
    return pkgs[:limit]


def analyze(pkg: dict, workdir: Path) -> dict:
    repo = pkg.get("repository", {})
    row = {"chart": f"{repo.get('name')}/{pkg.get('name')}", "version": pkg.get("version", ""),
           "stars": pkg.get("stars", 0), "rendered": False, "error": "",
           "subjects": 0, "findings": 0, "score": ""}
    row.update({r: 0 for r in RULES})
    rendered = workdir / "render.yaml"
    try:
        cmd = ["helm", "template", "ztlens-study", pkg["name"], "--repo", repo["url"],
               "--version", pkg["version"]]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if res.returncode != 0:
            row["error"] = res.stderr.strip().splitlines()[-1][:200] if res.stderr else "render failed"
            return row
        rendered.write_text(res.stdout)
        row["rendered"] = True
        rep = subprocess.run(["ztlens", "k8s", str(rendered), "--fail-on", "none"],
                             capture_output=True, text=True, timeout=120)
        report = json.loads(rep.stdout)
        row["subjects"] = report["principals_analyzed"]
        row["findings"] = report["summary"]["total"]
        row["score"] = report["posture"]["score"]
        for r, n in report["summary"]["by_rule"].items():
            row[r] = n
    except Exception as exc:  # keep going; record the failure
        row["error"] = f"{exc.__class__.__name__}: {exc}"[:200]
    return row


def summarize(rows: list[dict]) -> dict:
    ok = [r for r in rows if r["rendered"]]
    with_rbac = [r for r in ok if r["subjects"]]
    pct = lambda n, d: round(100 * n / d, 1) if d else 0.0
    rule_hits = {r: sum(1 for x in with_rbac if x[r]) for r in RULES}
    return {
        "charts_sampled": len(rows),
        "charts_rendered": len(ok),
        "charts_with_rbac": len(with_rbac),
        "pct_with_rbac_having_any_finding": pct(sum(1 for r in with_rbac if r["findings"]), len(with_rbac)),
        "pct_with_rbac_by_rule": {r: pct(n, len(with_rbac)) for r, n in rule_hits.items()},
        "median_score_with_rbac": sorted(float(r["score"]) for r in with_rbac)[len(with_rbac) // 2] if with_rbac else None,
        "render_errors": dict(Counter(r["error"].split(":")[0] for r in rows if r["error"]).most_common(5)),
        "generated": time.strftime("%Y-%m-%d"),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=300)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    work = OUT / "tmp"
    work.mkdir(exist_ok=True)
    rows = []
    for i, pkg in enumerate(sample(args.limit), 1):
        rows.append(analyze(pkg, work))
        print(f"[{i}/{args.limit}] {rows[-1]['chart']}: {rows[-1]['findings']} findings "
              f"{rows[-1]['error']}", file=sys.stderr)
    with (OUT / "helm_charts.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    s = summarize(rows)
    (OUT / "helm_summary.json").write_text(json.dumps(s, indent=2))
    names = {"K8S001": "cluster-wide wildcard / cluster-admin", "K8S002": "RBAC escalation verb",
             "K8S003": "can read Secrets", "K8S004": "exec or create workloads",
             "K8S005": "anonymous / all-authenticated", "K8S006": "default service account",
             "K8S007": "nodes/proxy"}
    md = [f"# RBAC in the {s['charts_sampled']} most-starred Helm charts ({s['generated']})", "",
          f"Rendered: {s['charts_rendered']}. With RBAC objects: {s['charts_with_rbac']}. "
          f"Of those, {s['pct_with_rbac_having_any_finding']}% have at least one finding.", "",
          "| Check | % of charts with RBAC |", "|---|---|"]
    md += [f"| {r} {names[r]} | {v}% |" for r, v in s["pct_with_rbac_by_rule"].items()]
    (OUT / "helm_summary.md").write_text("\n".join(md) + "\n")
    print(json.dumps(s, indent=2))


if __name__ == "__main__":
    main()
