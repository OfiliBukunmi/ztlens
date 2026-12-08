"""Risk-based vulnerability prioritization from free public data.

Takes the CVEs found by a scanner (Trivy JSON, Grype JSON, CycloneDX SBOM with
vulnerabilities, or a plain list of CVE IDs) and enriches each with:

* CISA Known Exploited Vulnerabilities (KEV) catalog - is it exploited in the wild?
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
* FIRST EPSS - probability of exploitation activity in the next 30 days
  https://www.first.org/epss/
* NIST NVD (optional) - CVSS base score and CWE
  https://nvd.nist.gov/developers/vulnerabilities

and assigns a priority so teams patch what attackers actually use first, as
recommended by CISA BOD 22-01 and NIST SP 800-40 Rev. 4.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import re
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .rules import Finding, Rule, Severity, register

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
EPSS_API = "https://api.first.org/data/v1/epss?cve={ids}"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

register(
    Rule("VUL001", "Known exploited vulnerability (CISA KEV)", Severity.CRITICAL, (5, 7),
         ("RA-5", "SI-2", "RA-3"),
         "Patch or mitigate first, by the KEV due date if you follow BOD 22-01; apply the "
         "vendor's required action from the catalog.",
         "The CVE is listed in CISA's catalog of vulnerabilities exploited in the wild.",
         "vulnerability", ("https://www.cisa.gov/known-exploited-vulnerabilities-catalog",)),
    Rule("VUL002", "High exploitation likelihood (EPSS)", Severity.HIGH, (5, 7),
         ("RA-5", "SI-2"),
         "Schedule in the next patch cycle; EPSS at or above the threshold means "
         "exploitation activity is likely within 30 days.",
         "FIRST EPSS probability is at or above the configured threshold.",
         "vulnerability", ("https://www.first.org/epss/",)),
    Rule("VUL003", "Critical severity, low observed exploitation", Severity.MEDIUM, (5,),
         ("RA-5", "SI-2"),
         "Patch on the normal cadence; monitor KEV and EPSS for changes.",
         "CVSS base score is 9.0 or higher but the CVE is not in KEV and EPSS is low.",
         "vulnerability", ("https://nvd.nist.gov/vuln-metrics/cvss",)),
)


@dataclass
class Vuln:
    cve: str
    component: str = ""
    version: str = ""
    scanner_severity: str = ""
    cvss: float | None = None
    kev: dict | None = None
    epss: float | None = None
    percentile: float | None = None
    cwe: list[str] = field(default_factory=list)


# ---------- input parsing ----------

def parse_scan(path: str | Path) -> list[Vuln]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [Vuln(c.upper()) for c in dict.fromkeys(m.upper() for m in CVE_RE.findall(text))]
    out: list[Vuln] = []
    if isinstance(data, dict) and "Results" in data:  # Trivy
        for res in data.get("Results") or []:
            for v in res.get("Vulnerabilities") or []:
                score = None
                for src in (v.get("CVSS") or {}).values():
                    score = max(score or 0, src.get("V3Score") or 0) or score
                out.append(Vuln(v["VulnerabilityID"], v.get("PkgName", ""),
                                v.get("InstalledVersion", ""), v.get("Severity", ""), score))
    elif isinstance(data, dict) and "matches" in data:  # Grype
        for m in data["matches"]:
            v, a = m.get("vulnerability", {}), m.get("artifact", {})
            score = max((c.get("metrics", {}).get("baseScore", 0) for c in v.get("cvss", [])),
                        default=None)
            out.append(Vuln(v.get("id", ""), a.get("name", ""), a.get("version", ""),
                            v.get("severity", ""), score or None))
    elif isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        comps = {c.get("bom-ref"): c for c in data.get("components", [])}
        for v in data.get("vulnerabilities", []):
            score = max((r.get("score") or 0 for r in v.get("ratings", [])), default=0) or None
            for aff in v.get("affects") or [{}]:
                c = comps.get(aff.get("ref"), {})
                out.append(Vuln(v.get("id", ""), c.get("name", aff.get("ref", "")),
                                c.get("version", ""), "", score))
    else:
        ids = CVE_RE.findall(json.dumps(data))
        out = [Vuln(c.upper()) for c in dict.fromkeys(i.upper() for i in ids)]
    # Scanners also report GHSA/OS advisories; KEV and EPSS are keyed by CVE.
    return [v for v in out if CVE_RE.fullmatch(v.cve)]


# ---------- public feeds ----------

def _cache_dir() -> Path:
    d = Path(os.environ.get("ZTLENS_CACHE", Path.home() / ".cache" / "ztlens"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def _http(url: str, timeout: int = 60, body: bytes | None = None) -> bytes:
    headers = {"User-Agent": "ztlens (open-source security tool)"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if "nvd.nist.gov" in url and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def load_kev(path: str | None = None, offline: bool = False, max_age_h: int = 24) -> dict:
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    else:
        cache = _cache_dir() / "kev.json"
        fresh = cache.exists() and time.time() - cache.stat().st_mtime < max_age_h * 3600
        if not fresh and not offline:
            for url in KEV_URLS:
                try:
                    cache.write_bytes(_http(url))
                    break
                except Exception:
                    continue
        if not cache.exists():
            raise SystemExit("KEV catalog unavailable; pass --kev FILE or run online once")
        data = json.loads(cache.read_text(encoding="utf-8"))
    return {v["cveID"].upper(): v for v in data.get("vulnerabilities", [])}


def load_epss_file(path: str) -> dict[str, tuple[float, float]]:
    raw = Path(path).read_bytes()
    if path.endswith(".gz"):
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8")
    if text.lstrip().startswith("{"):
        rows = json.loads(text).get("data", [])
        return {r["cve"].upper(): (float(r["epss"]), float(r["percentile"])) for r in rows}
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    return {r["cve"].upper(): (float(r["epss"]), float(r["percentile"]))
            for r in csv.DictReader(io.StringIO("\n".join(lines)))}


def fetch_epss(cves: list[str]) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), 100):
        chunk = ",".join(cves[i:i + 100])
        data = json.loads(_http(EPSS_API.format(ids=chunk) + "&limit=100"))
        for r in data.get("data", []):
            out[r["cve"].upper()] = (float(r["epss"]), float(r["percentile"]))
    return out


def fetch_nvd(cve: str) -> tuple[float | None, list[str]]:
    cache = _cache_dir() / f"nvd-{cve}.json"
    if not cache.exists():
        cache.write_bytes(_http(NVD_API.format(id=cve)))
        if not os.environ.get("NVD_API_KEY"):
            time.sleep(6)  # public rate limit: 5 requests per rolling 30 seconds
    data = json.loads(cache.read_text())
    items = data.get("vulnerabilities") or []
    if not items:
        return None, []
    c = items[0]["cve"]
    score = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in c.get("metrics", {}).get(key, []):
            score = max(score or 0, m["cvssData"]["baseScore"])
        if score is not None:
            break
    cwes = [d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])]
    return score, sorted(set(cwes))


# ---------- prioritization ----------

def enrich(vulns: list[Vuln], kev: dict, epss: dict[str, tuple[float, float]],
           use_nvd: bool = False) -> list[Vuln]:
    for v in vulns:
        v.cve = v.cve.upper()
        v.kev = kev.get(v.cve)
        if v.cve in epss:
            v.epss, v.percentile = epss[v.cve]
        if use_nvd and v.cvss is None:
            try:
                v.cvss, v.cwe = fetch_nvd(v.cve)
            except Exception:
                pass
    return vulns


def prioritize(vulns: list[Vuln], epss_threshold: float = 0.1) -> list[Finding]:
    from .rules import RULES
    findings: list[Finding] = []
    for v in vulns:
        subject = f"{v.component}@{v.version}" if v.component else v.cve
        ev = [f"cve: {v.cve}"]
        if v.epss is not None:
            ev.append(f"EPSS: {v.epss:.3f} (percentile {v.percentile:.2f})")
        if v.cvss is not None:
            ev.append(f"CVSS: {v.cvss}")
        if v.cwe:
            ev.append("CWE: " + ", ".join(v.cwe))
        if v.kev:
            import datetime as _dt
            from .threatintel import kev_context
            k = v.kev
            ev += kev_context(k, _dt.date.today().isoformat())
            ev += [f"KEV added {k.get('dateAdded')}, due {k.get('dueDate')}",
                   f"ransomware use: {k.get('knownRansomwareCampaignUse', 'Unknown')}",
                   f"required action: {k.get('requiredAction', '')}"]
            sev = Severity.CRITICAL
            if k.get("knownRansomwareCampaignUse", "").lower() != "known" and (v.epss or 0) < 0.01:
                sev = Severity.HIGH
            findings.append(Finding(RULES["VUL001"], subject,
                                    f"{v.cve} in {subject} is exploited in the wild "
                                    f"({k.get('vendorProject', '')} {k.get('product', '')})".strip(),
                                    sev, ev))
        elif v.epss is not None and v.epss >= epss_threshold:
            findings.append(Finding(RULES["VUL002"], subject,
                                    f"{v.cve} in {subject} has a {v.epss:.0%} chance of "
                                    "exploitation activity in the next 30 days", Severity.HIGH, ev))
        elif v.cvss is not None and v.cvss >= 9.0:
            findings.append(Finding(RULES["VUL003"], subject,
                                    f"{v.cve} in {subject} is critical (CVSS {v.cvss}) but not "
                                    "known to be exploited", Severity.MEDIUM, ev))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule.id, f.principal))
    return findings
