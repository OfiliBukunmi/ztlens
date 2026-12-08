"""Append a dated snapshot of public adoption metrics to metrics/adoption.csv.

Usage: GITHUB_TOKEN=... python scripts/adoption_metrics.py OfiliBukunmi/ztlens
Collects GitHub stars, forks, watchers, open issues, contributors, 14-day traffic
(clones/views need a token with push access) and PyPI downloads (pypistats.org).
Run it on a schedule (see .github/workflows/metrics.yml) so a dated history exists.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
import sys
import urllib.request
from pathlib import Path


def get(url: str, token: str | None = None):
    req = urllib.request.Request(url, headers={"User-Agent": "ztlens-metrics",
                                               "Accept": "application/vnd.github+json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except Exception as exc:  # metrics are best effort
        print(f"warn: {url}: {exc}", file=sys.stderr)
        return None


def main(repo: str) -> None:
    token = os.environ.get("GITHUB_TOKEN")
    api = f"https://api.github.com/repos/{repo}"
    info = get(api, token) or {}
    contributors = get(f"{api}/contributors?per_page=100", token) or []
    views = get(f"{api}/traffic/views", token) or {}
    clones = get(f"{api}/traffic/clones", token) or {}
    pypi = (get("https://pypistats.org/api/packages/ztlens/recent") or {}).get("data", {})
    row = {
        "date": dt.date.today().isoformat(),
        "stars": info.get("stargazers_count", ""),
        "forks": info.get("forks_count", ""),
        "watchers": info.get("subscribers_count", ""),
        "open_issues": info.get("open_issues_count", ""),
        "contributors": len(contributors),
        "views_14d": views.get("count", ""),
        "unique_visitors_14d": views.get("uniques", ""),
        "clones_14d": clones.get("count", ""),
        "pypi_downloads_last_month": pypi.get("last_month", ""),
    }
    out = Path("metrics/adoption.csv")
    out.parent.mkdir(exist_ok=True)
    new = not out.exists()
    with out.open("a", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    print(row)


if __name__ == "__main__":
    main(sys.argv[1])
