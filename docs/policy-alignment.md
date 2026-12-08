# Alignment with NIST guidance and U.S. federal cybersecurity policy

ztlens maps every finding to published frameworks so results can feed risk management and
compliance work directly. These mappings show *relevance*; ztlens does not certify compliance.

| Publication | How ztlens uses it |
|---|---|
| **NIST SP 800-207**, Zero Trust Architecture (2020) | Every rule is mapped to the Section 2.1 tenets it supports; reports and the dashboard group findings and risk by tenet. |
| **NIST SP 800-207A**, Zero Trust model for access control in cloud-native applications (2023) | Rules about workload and service identities (Kubernetes service accounts and RBAC, CI/CD token scope, cross-boundary trust) are flagged `nist_800_207a`. |
| **NIST Cybersecurity Framework 2.0** (2024) | Every rule carries CSF 2.0 subcategories (e.g. PR.AA-05 least privilege, GV.SC-07 supplier risk, ID.RA-01/02/05 vulnerability and threat intelligence); reports count findings per CSF function (Govern, Identify, Protect, Detect, Respond, Recover). |
| **NIST SP 800-61 Rev. 3**, Incident response as a CSF 2.0 Community Profile (2025) | Findings that may indicate an existing compromise (actively exploited CVEs, actions hijacked in supply-chain attacks) carry incident-response guidance: scope, review logs for the exposure window, rotate credentials, record lessons learned. |
| **NIST SP 800-53 Rev. 5** | Each rule lists the controls it provides evidence for. |
| **Executive Order 14028** (2021), Sec. 4 software supply chain security | `gha` and `deps` assess CI/CD pipelines and SBOM-listed dependencies. |
| **OMB M-22-09**, federal Zero Trust strategy (2022) | Identity and least-privilege findings for Kubernetes (and the AWS add-on) are tagged with this context. |
| **CISA BOD 22-01** and the KEV catalog | `vulns` and `deps` prioritize KEV entries first and flag those past the federal remediation due date. |
| **CISA Emergency Directives** | When a KEV entry references an Emergency Directive (for example ED 25-03 on Cisco firewalls, ED 26-03 on Cisco SD-WAN), the finding names it. |
| **OMB M-24-15** (FedRAMP modernization) and 44 U.S.C. 3609 continuous monitoring | Posture scores and `trend` support continuous, automated monitoring over time. |

## Recent attacks ztlens detects

| Incident (public source) | ztlens check |
|---|---|
| tj-actions/changed-files and reviewdog/action-setup GitHub Actions compromised, March 2025 (CISA alert; CVE-2025-30066, CVE-2025-30154 in KEV) | GHA007 flags any workflow that uses them; GHA003 flags the unpinned tags that let the attack spread |
| Trivy, trivy-action and setup-trivy releases hijacked, March 2026 (GHSA-69fq-xp46-6x23; CVE-2026-33634 in KEV) | GHA007; VUL001 for the affected binaries when found in scans |
| Shai-Hulud npm worm, September 2025 (CISA alert "Widespread Supply Chain Compromise Impacting npm Ecosystem") and Mini Shai-Hulud / TanStack and Nx Console compromises, May 2026 (CVE-2026-45321, CVE-2026-48027 in KEV) | `deps` on package-lock.json via OSV, with KEV entries ranked first and labelled as supply-chain compromises |
| Malicious GitHub Actions workflows injected to steal CI/CD and cloud secrets (CISA advisory, 28 May 2026) | GHA001, GHA002, GHA004 reduce what an injected or poisoned workflow can reach |
| Cisco firewall and SD-WAN exploitation under Emergency Directives 25-03 and 26-03 | `vulns` names the directive for affected CVEs found in scans |

The curated list of compromised actions lives in `src/ztlens/threatintel.py`; `ztlens gha --kev FILE`
additionally flags any GitHub Action named in the current KEV catalog.
