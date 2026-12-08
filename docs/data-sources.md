# Data sources

| Source | Publisher | URL | Used for | Licence/terms |
|---|---|---|---|---|
| Known Exploited Vulnerabilities catalog | CISA | https://www.cisa.gov/known-exploited-vulnerabilities-catalog (mirror: github.com/cisagov/kev-data) | VUL001, due dates, ransomware use, required action | Public domain (U.S. Government work) |
| Exploit Prediction Scoring System | FIRST | https://www.first.org/epss/ (API: api.first.org/data/v1/epss) | VUL002 exploitation probability and percentile | Free to use; see FIRST EPSS usage guidance |
| National Vulnerability Database API 2.0 | NIST | https://nvd.nist.gov/developers/vulnerabilities | CVSS base score and CWE when the scanner did not supply one (`--nvd`) | Public; "This product uses the NVD API but is not endorsed or certified by the NVD." |
| OSV.dev API | Google / OpenSSF | https://osv.dev, https://google.github.io/osv.dev/api/ | VUL004 dependency advisories, aliases and fixed versions | CC BY 4.0 data; free API |
| GitHub Actions security hardening; GitHub Security Lab guidance | GitHub | docs.github.com, securitylab.github.com | GHA001–GHA006 | Public documentation |
| OpenSSF Scorecard checks | OpenSSF | github.com/ossf/scorecard | GHA003, GHA004 rationale | Apache-2.0 |
| Artifact Hub | CNCF | https://artifacthub.io | Helm chart sample for the research study | Public API |
| Policy evaluation logic | AWS public documentation | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html | AWS evaluation model | Public documentation |
| RBAC Good Practices | Kubernetes documentation | https://kubernetes.io/docs/concepts/security/rbac-good-practices/ | Kubernetes checks | CC BY 4.0 |
| Kubernetes Hardening Guidance v1.2 | NSA and CISA | media.defense.gov (CTR_KUBERNETES_HARDENING_GUIDANCE_1.2) | Kubernetes checks | Public |
| Zero Trust Architecture, SP 800-207; SP 800-53 Rev. 5 | NIST | https://csrc.nist.gov/pubs/sp/800/207/final | Finding-to-control mapping | Public |

Downloaded feeds are cached in `~/.cache/ztlens` (override with `ZTLENS_CACHE`); KEV is refreshed after 24 hours.
Set `NVD_API_KEY` for faster NVD lookups. Test fixtures contain a real KEV extract and **illustrative** EPSS values.
