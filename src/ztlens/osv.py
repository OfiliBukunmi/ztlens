"""Open-source dependency vulnerabilities from OSV.dev, enriched with KEV and EPSS.

OSV (https://osv.dev, Google/OpenSSF) aggregates advisories from GitHub (GHSA), PyPI,
npm, Go, crates.io, Maven, RubyGems, NuGet, Debian, Alpine and more. ztlens queries it
with package URLs (purls), maps each advisory to its CVE aliases, and then applies the
same KEV/EPSS prioritization as ``ztlens vulns``.

Inputs: CycloneDX or SPDX JSON SBOMs, requirements.txt (pinned ==), package-lock.json.
API reference: https://google.github.io/osv.dev/api/
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rules import Finding, Rule, Severity, register
from .vuln import Vuln, _http

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"

register(
    Rule("VUL004", "Vulnerable open-source dependency (OSV)", Severity.MEDIUM, (5,),
         ("RA-5", "SI-2", "SR-3"),
         "Upgrade to a fixed version listed in the advisory, or remove the dependency.",
         "An OSV advisory affects the exact package version in use.",
         "dependencies", ("https://osv.dev",)),
)


@dataclass
class Package:
    purl: str
    advisories: list[dict] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.purl.split("/", 1)[-1]


def parse_dependencies(path: str | Path) -> list[Package]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    purls: list[str] = []
    if p.name.startswith("requirements") and p.suffix in (".txt", ""):
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([^\s;#]+)", line)
            if m:
                purls.append(f"pkg:pypi/{m.group(1).lower()}@{m.group(3)}")
    else:
        data = json.loads(text)
        if data.get("bomFormat") == "CycloneDX":
            purls = [c["purl"] for c in data.get("components", []) if c.get("purl")]
        elif "spdxVersion" in data:
            for pkg in data.get("packages", []):
                for ref in pkg.get("externalRefs", []):
                    if ref.get("referenceType") == "purl":
                        purls.append(ref["referenceLocator"])
        elif "packages" in data and isinstance(data["packages"], dict):  # npm lockfile v2/v3
            for key, info in data["packages"].items():
                if key.startswith("node_modules/") and info.get("version"):
                    name = key.rsplit("node_modules/", 1)[1]
                    purls.append(f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{info['version']}")
        else:
            raise SystemExit(f"{path}: unrecognised dependency file")
    seen = dict.fromkeys(u for u in purls if "@" in u.split("/", 1)[-1])
    return [Package(u) for u in seen]


def query_osv(packages: list[Package], fetch=_http) -> list[Package]:
    """Attach full OSV advisories to each package (network)."""
    ids_by_pkg: dict[str, list[str]] = {}
    for i in range(0, len(packages), 500):
        chunk = packages[i:i + 500]
        body = json.dumps({"queries": [{"package": {"purl": p.purl}} for p in chunk]}).encode()
        data = json.loads(fetch(OSV_BATCH, body=body))
        for pkg, res in zip(chunk, data.get("results", [])):
            ids_by_pkg[pkg.purl] = [v["id"] for v in res.get("vulns", [])]
    cache: dict[str, dict] = {}
    for pkg in packages:
        for vid in ids_by_pkg.get(pkg.purl, []):
            if vid not in cache:
                cache[vid] = json.loads(fetch(OSV_VULN.format(id=vid)))
            pkg.advisories.append(cache[vid])
    return packages


def to_vulns(packages: list[Package]) -> tuple[list[Vuln], dict[str, dict]]:
    """One Vuln per distinct issue per package.

    OSV often holds several advisories for one issue (e.g. PYSEC and GHSA records sharing a
    CVE alias). They are grouped by CVE when there is one, keeping the highest severity,
    every advisory id and the union of fixed versions.
    """
    order = ["", "LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]
    vulns: list[Vuln] = []
    meta: dict[str, dict] = {}
    for pkg in packages:
        name, _, version = pkg.name.rpartition("@")
        name = name.replace("%40", "@")
        for adv in pkg.advisories:
            cves = sorted(a for a in adv.get("aliases", []) + [adv["id"]] if a.startswith("CVE-"))
            key = cves[0] if cves else adv["id"]
            fixed = {e["fixed"] for a in adv.get("affected", [])
                     for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e}
            sev = ((adv.get("database_specific") or {}).get("severity") or "").upper()
            mkey = f"{key}|{name}|{version}"
            if mkey not in meta:
                vulns.append(Vuln(key, name, version))
                meta[mkey] = {"osv_ids": [], "summary": "", "fixed": set(), "osv_severity": ""}
            m = meta[mkey]
            if adv["id"] not in m["osv_ids"]:
                m["osv_ids"].append(adv["id"])
            m["summary"] = m["summary"] or adv.get("summary", "")
            m["fixed"] |= fixed
            if order.index(sev if sev in order else "") > order.index(m["osv_severity"]):
                m["osv_severity"] = sev
    for m in meta.values():
        m["fixed"] = sorted(m["fixed"])
        m["osv_ids"].sort(key=lambda i: (not i.startswith("GHSA"), i))
        m["osv_id"] = ", ".join(m["osv_ids"])
    return vulns, meta


_OSV_SEV = {"CRITICAL": Severity.HIGH, "HIGH": Severity.MEDIUM, "MODERATE": Severity.LOW,
            "MEDIUM": Severity.LOW, "LOW": Severity.INFO}


def remaining_findings(vulns: list[Vuln], meta: dict[str, dict],
                       already: set[str]) -> list[Finding]:
    """VUL004 for advisories that KEV/EPSS/CVSS prioritization did not already report."""
    from .rules import RULES
    out = []
    for v in vulns:
        subject = f"{v.component}@{v.version}"
        if (v.cve, subject) in already:
            continue
        m = meta.get(f"{v.cve}|{v.component}|{v.version}", {})
        sev = _OSV_SEV.get(m.get("osv_severity", "").upper(), Severity.LOW)
        ev = [f"cve: {v.cve}"] if v.cve.startswith("CVE-") else []
        ev.append(f"advisory: {m.get('osv_id', v.cve)}")
        if m.get("fixed"):
            ev.append("fixed in: " + ", ".join(m["fixed"]))
        if v.epss is not None:
            ev.append(f"EPSS: {v.epss:.3f}")
        label = v.cve if v.cve.startswith("CVE-") else m.get("osv_ids", [v.cve])[0]
        out.append(Finding(RULES["VUL004"], subject,
                           f"{label} affects {subject}: {m.get('summary', '')}".rstrip(": "),
                           sev, ev))
    return out
