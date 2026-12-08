"""Curated public threat intelligence on recent supply-chain attacks.

Each entry is a CI/CD component that was compromised in an incident tracked by CISA
(listed in the Known Exploited Vulnerabilities catalog). Sources are cited per entry.
Update this list as CISA adds entries; `ztlens gha --kev FILE` also matches any KEV
entry whose product names a GitHub Action.
"""

from __future__ import annotations

import re

COMPROMISED_ACTIONS: dict[str, dict] = {
    "tj-actions/changed-files": {
        "cve": "CVE-2025-30066", "when": "March 2025",
        "what": "tags repointed to code that printed CI secrets into workflow logs",
        "refs": ["https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction"],
    },
    "reviewdog/action-setup": {
        "cve": "CVE-2025-30154", "when": "March 2025",
        "what": "tag v1 repointed to code that dumped secrets into workflow logs",
        "refs": ["https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction"],
    },
    "aquasecurity/trivy-action": {
        "cve": "CVE-2026-33634", "when": "19-20 March 2026",
        "what": "76 of 77 version tags force-pushed to credential-stealing commits",
        "refs": ["https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23"],
    },
    "aquasecurity/setup-trivy": {
        "cve": "CVE-2026-33634", "when": "19 March 2026",
        "what": "tags v0.2.0-v0.2.6 force-pushed to credential-stealing commits",
        "refs": ["https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23"],
    },
}


def actions_from_kev(kev: dict) -> dict[str, dict]:
    """Derive owner/name of GitHub Actions named in KEV entries (e.g. 'tj-actions/changed-files GitHub Action')."""
    out = {}
    for cve, e in kev.items():
        text = f"{e.get('product', '')} {e.get('vulnerabilityName', '')}"
        if "github action" not in text.lower():
            continue
        m = re.search(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+) GitHub Action", text)
        if m:
            out[m.group(1).lower()] = {"cve": cve, "when": e.get("dateAdded", ""),
                                       "what": e.get("vulnerabilityName", ""), "refs": []}
    return out


DIRECTIVE = re.compile(r"cisa\.gov/news-events/directives/(ed|bod)-(\d{2})-(\d{2})", re.I)


def kev_context(entry: dict, today: str) -> list[str]:
    """Evidence lines from a KEV entry: directives referenced and federal due-date status."""
    lines = []
    seen = set()
    for kind, yy, nn in DIRECTIVE.findall(entry.get("notes", "") + entry.get("requiredAction", "")):
        tag = f"{'Emergency Directive' if kind.lower() == 'ed' else 'Binding Operational Directive'} {kind.upper()} {yy}-{nn}"
        if tag not in seen:
            seen.add(tag)
            lines.append(f"CISA {tag} applies")
    due = entry.get("dueDate", "")
    if due and due < today:
        lines.append(f"past the federal remediation due date ({due}, BOD 22-01)")
    if re.search(r"embedded malicious code|supply.chain", entry.get("vulnerabilityName", "") +
                 entry.get("notes", ""), re.I):
        lines.append("supply-chain compromise: malicious code was published under a trusted identity")
    return lines
