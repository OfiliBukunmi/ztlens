"""Append a dated snapshot of public adoption metrics to metrics/adoption.csv.

Usage: GITHUB_TOKEN=... python scripts/adoption_metrics.py OfiliBukunmi/ztlens
Collects GitHub stars, forks, watchers, open issues, contributors, 14-day traffic
(clones/views need a token with push access) and PyPI downloads (pypistats.org).
Run it daily (see .github/workflows/metrics.yml) so a dated history exists.

Also keeps a per-day history in metrics/daily.json (GitHub only exposes the last 14 days
of traffic, so each run merges the new days in) and writes docs/dashboard/adoption.json,
which the public adoption page (docs/dashboard/adoption.html) reads. Website visitors come
from GoatCounter when GOATCOUNTER_TOKEN is set (GOATCOUNTER_SITE defaults to ofilibukunmi).
Only real measured values are written; a source that is not connected is reported as such.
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


def get_gc(site: str, token: str, start: str):
    url = f"https://{site}.goatcounter.com/api/v0/stats/total?start={start}T00:00:00Z"
    req = urllib.request.Request(url, headers={"User-Agent": "ztlens-metrics", "Content-Type": "application/json",
                                               "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except Exception as exc:
        print(f"warn: goatcounter: {exc}", file=sys.stderr)
        return None


def update_daily(views: dict, clones: dict, row: dict) -> None:
    """Merge per-day values from every source into metrics/daily.json and write adoption.json."""
    path = Path("metrics/daily.json")
    daily: dict = json.loads(path.read_text()) if path.exists() else {}
    connected = {"github_traffic": bool(views.get("views") is not None), "pypi": False, "website": False}

    def put(day: str, key: str, value) -> None:
        daily.setdefault(day[:10], {})[key] = value

    for v in views.get("views") or []:
        put(v["timestamp"], "github_views", v["count"]); put(v["timestamp"], "github_unique_visitors", v["uniques"])
    for c in clones.get("clones") or []:
        put(c["timestamp"], "repo_clones", c["count"])
    overall = get("https://pypistats.org/api/packages/ztlens/overall?mirrors=false")
    if overall and overall.get("data") is not None:
        connected["pypi"] = True
        for d in overall["data"]:
            if d.get("category") == "without_mirrors":
                put(d["date"], "pypi_downloads", d["downloads"])
    gc_token = os.environ.get("GOATCOUNTER_TOKEN")
    if gc_token:
        start = (dt.date.today() - dt.timedelta(days=30)).isoformat()
        total = get_gc(os.environ.get("GOATCOUNTER_SITE", "ofilibukunmi"), gc_token, start)
        if total is not None:
            connected["website"] = True
            for d in total.get("stats") or []:
                put(d["day"], "website_visitors", d.get("daily", 0))
    path.parent.mkdir(exist_ok=True)
    daily = dict(sorted(daily.items()))
    path.write_text(json.dumps(daily, indent=1) + "\n")

    keys = ["github_views", "github_unique_visitors", "repo_clones", "pypi_downloads", "website_visitors"]
    totals = {k: sum(d.get(k, 0) for d in daily.values()) for k in keys}
    weeks: dict = {}
    for day, vals in daily.items():
        y, w, _ = dt.date.fromisoformat(day).isocalendar()
        wk = weeks.setdefault(f"{y}-W{w:02d}", {k: 0 for k in keys})
        for k in keys:
            wk[k] += vals.get(k, 0)
    out = {
        "as_of": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "first_day": next(iter(daily), None),
        "connected": connected,
        "totals": totals,
        "github": {k: row[k] for k in ("stars", "forks", "watchers", "contributors")},
        "daily": [{"day": k, **v} for k, v in daily.items()],
        "weekly": [{"week": k, **v} for k, v in sorted(weeks.items())],
    }
    Path("docs/dashboard/adoption.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("connected", "totals", "github")}))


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
    update_daily(views, clones, row)


if __name__ == "__main__":
    main(sys.argv[1])
