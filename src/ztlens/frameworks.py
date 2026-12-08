"""Framework and policy alignment for every rule.

* NIST Cybersecurity Framework (CSF) 2.0 subcategories (NIST CSWP 29, Feb 2024)
* NIST SP 800-207A applicability: identity-tier policies for workload and service
  identities in cloud-native environments
* NIST SP 800-61 Rev. 3 (a CSF 2.0 Community Profile): findings that indicate a
  possible compromise carry incident-response guidance
* U.S. policy context the finding is relevant to (not a compliance determination)

The SP 800-207 tenets and SP 800-53 controls live on each Rule in rules.py.
"""

from __future__ import annotations

CSF_FUNCTIONS = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect",
                 "RS": "Respond", "RC": "Recover"}

CSF: dict[str, tuple[str, ...]] = {
    # Kubernetes RBAC
    "K8S001": ("PR.AA-05",), "K8S002": ("PR.AA-05",), "K8S003": ("PR.AA-05", "PR.DS-01"),
    "K8S004": ("PR.AA-05", "PR.PS-01"), "K8S005": ("PR.AA-03", "PR.AA-05"),
    "K8S006": ("PR.AA-01", "PR.AA-05"), "K8S007": ("PR.AA-05", "PR.IR-01"),
    # CI/CD
    "GHA001": ("PR.PS-06", "GV.SC-07"), "GHA002": ("PR.PS-06",), "GHA003": ("GV.SC-07", "PR.PS-02"),
    "GHA004": ("PR.AA-05",), "GHA005": ("PR.IR-01", "PR.PS-06"), "GHA006": ("PR.PS-06", "GV.SC-07"),
    "GHA007": ("GV.SC-07", "ID.RA-02", "RS.MA-01", "DE.AE-02"),
    # Vulnerabilities and dependencies
    "VUL001": ("ID.RA-01", "ID.RA-02", "ID.RA-05", "PR.PS-02"), "VUL002": ("ID.RA-01", "ID.RA-05"),
    "VUL003": ("ID.RA-01",), "VUL004": ("ID.RA-01", "GV.SC-07", "PR.PS-02"),
    # AWS add-on
    "ZTL001": ("PR.AA-05",), "ZTL002": ("PR.AA-05",), "ZTL003": ("PR.AA-05",),
    "ZTL004": ("PR.AA-05",), "ZTL005": ("PR.AA-03", "PR.AA-05"), "ZTL006": ("PR.AA-01", "PR.AA-03"),
    "ZTL007": ("PR.PS-01", "PR.AA-05"), "ZTL008": ("PR.PS-04", "DE.CM-09"),
}

# Workload/service-identity controls in cloud-native environments (SP 800-207A scope).
SP800_207A = {"K8S001", "K8S002", "K8S003", "K8S004", "K8S005", "K8S006", "K8S007",
              "GHA001", "GHA004", "ZTL005", "ZTL007"}

# Findings that may mean a compromise already happened: handle as incidents.
INCIDENT = {"GHA007", "VUL001"}
SP800_61R3_NOTE = ("Treat as a potential incident (NIST SP 800-61r3): scope exposure, review logs "
                   "for the affected window, rotate any credentials the component could reach, "
                   "and record lessons learned.")

POLICY: dict[str, tuple[str, ...]] = {
    "github-actions": ("EO 14028 Sec. 4 (software supply chain security)",),
    "dependencies": ("EO 14028 Sec. 4 (software supply chain security)",),
    "vulnerability": ("CISA BOD 22-01 (Known Exploited Vulnerabilities)",),
    "kubernetes": ("OMB M-22-09 (federal Zero Trust strategy)",),
    "aws": ("OMB M-22-09 (federal Zero Trust strategy)",),
}


def annotate(d: dict) -> dict:
    """Add framework fields to a finding dict (Finding.to_dict output)."""
    rid = d["rule_id"]
    d["nist_csf_2"] = list(CSF.get(rid, ()))
    d["nist_800_207a"] = rid in SP800_207A
    d["policy_context"] = list(POLICY.get(d.get("source", ""), ()))
    if rid in INCIDENT:
        d["incident_response"] = SP800_61R3_NOTE
    from .explain import explanation
    d["explanation"] = explanation(rid)
    return d


def csf_function_counts(findings: list[dict]) -> dict[str, int]:
    counts = {name: 0 for name in CSF_FUNCTIONS.values()}
    for f in findings:
        for fn in {CSF_FUNCTIONS[s[:2]] for s in f.get("nist_csf_2", [])}:
            counts[fn] += 1
    return counts
