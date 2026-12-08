# ztlens

**Zero Trust analysis across cloud IAM, Kubernetes RBAC and public vulnerability intelligence, mapped to NIST SP 800-207.**

Zero Trust asks two questions about every resource: *who can reach it*, and *how exposed is it*.
Teams usually answer them with separate tools that each look at one layer. ztlens answers both from
the data you already have and from free public sources, and puts the results in one report:

| Source | Input | What ztlens finds |
|---|---|---|
| **AWS IAM** | `aws iam get-account-authorization-details` export + SCP layers | Effective administrators, privilege-escalation paths, wildcard grants, open role trust policies, principals that can disable logging, and what a proposed SCP change would break. Identity policies, permissions boundaries and every SCP layer are evaluated together. |
| **Kubernetes RBAC** | `kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o json`, or RBAC manifests (JSON/YAML, e.g. from a Helm chart) | Cluster-admin and wildcard bindings, escalation verbs (escalate, bind, impersonate, token minting, CSR approval), Secret readers, exec/workload creation, nodes/proxy, anonymous or all-authenticated grants, and permissions on default service accounts. |
| **Vulnerabilities** | Trivy JSON, Grype JSON, CycloneDX SBOM, or a list of CVE IDs | Risk-based priority using the **CISA Known Exploited Vulnerabilities** catalog, **FIRST EPSS** exploit-likelihood scores and **NIST NVD** CVSS/CWE data, so exploited and likely-exploited issues are fixed first. |

Configuration analysis runs offline on files you export; ztlens needs no cloud or cluster credentials.
The vulnerability module downloads only public feeds (or uses local copies with `--offline`).

## Install

```bash
pip install "git+https://github.com/OfiliBukunmi/ztlens#egg=ztlens[yaml]"
```

## Quick start

```bash
# AWS
ztlens aws --iam iam.json --org org.json --format markdown
ztlens org-diff --iam iam.json --before org.json --after org-proposed.json --requirements req.json
ztlens explain --iam iam.json --org org.json --principal app-role --action s3:PutObject

# Kubernetes
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o json > rbac.json
ztlens k8s rbac.json --format markdown
helm template my-release some/chart | ztlens k8s /dev/stdin     # check a chart before installing

# Vulnerabilities
trivy image -f json -o trivy.json myimage:tag
ztlens vulns trivy.json --nvd --format markdown

# One combined report for the dashboard
ztlens merge aws.json k8s.json vulns.json -o report.json
```

Every command can write `json`, `markdown` or `sarif` (GitHub code scanning) and exits non-zero
when findings reach `--fail-on` (default `high`), so it can gate CI.

## Checks

| Rule | Source | Finding | NIST 800-207 tenets | NIST 800-53 |
|---|---|---|---|---|
| ZTL001 | AWS | Effective full administrator | 3, 6 | AC-6, AC-6(5) |
| ZTL002 | AWS | Privilege-escalation path (23 public techniques) | 3, 6 | AC-6, AC-6(10), AC-3 |
| ZTL003 | AWS | Service-wide wildcard on all resources | 3, 4 | AC-6 |
| ZTL004 | AWS | Allow with NotAction/NotResource | 4 | AC-6, AC-3 |
| ZTL005 | AWS | Role trust policy open to anyone, or cross-account without conditions | 6 | AC-3, IA-2, AC-17 |
| ZTL006 | AWS | Long-lived IAM user with standing permissions | 3, 6 | IA-2, IA-5, AC-2 |
| ZTL007 | AWS | Declared workload access blocked by a guardrail | 4, 6 | CM-3, CM-4, AC-3 |
| ZTL008 | AWS | Security telemetry can be disabled | 5, 7 | AU-9, AU-6, SI-4 |
| K8S001 | Kubernetes | Cluster-wide wildcard or cluster-admin | 3, 6 | AC-6, AC-6(5) |
| K8S002 | Kubernetes | RBAC escalation verb | 3, 6 | AC-6, AC-6(10) |
| K8S003 | Kubernetes | Can read Secrets | 1, 3 | AC-6, SC-28 |
| K8S004 | Kubernetes | Can exec into or create workloads | 3, 6 | AC-6, CM-7 |
| K8S005 | Kubernetes | Anonymous or all-authenticated access | 6 | AC-3, IA-2, AC-14 |
| K8S006 | Kubernetes | Default service account has permissions | 3 | AC-6, IA-9 |
| K8S007 | Kubernetes | nodes/proxy (kubelet) access | 6 | AC-6, AC-3 |
| VUL001 | Vulnerabilities | Known exploited (CISA KEV) | 5, 7 | RA-5, SI-2, RA-3 |
| VUL002 | Vulnerabilities | High exploitation likelihood (EPSS ≥ threshold) | 5, 7 | RA-5, SI-2 |
| VUL003 | Vulnerabilities | Critical CVSS, no observed exploitation | 5 | RA-5, SI-2 |

## GitHub Action

```yaml
- uses: OfiliBukunmi/ztlens@v0.2.0
  with:
    command: k8s
    args: deploy/rbac.yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ztlens.sarif
```

## Dashboard

**Live demo: https://ofilibukunmi.github.io/ztlens/**

`docs/dashboard/` is a static page (published with GitHub Pages) that shows any ztlens JSON report,
filterable by source, severity and text. Reports are read in the browser and never uploaded.

## Documentation

- [Input formats](docs/input-formats.md)
- [AWS evaluation model](docs/evaluation-model.md)
- [Data sources and how they are used](docs/data-sources.md)
- [Roadmap](docs/roadmap.md)

## Limitations

- AWS: resource-based policy grants and condition-key values are not evaluated yet (conditions make a result `conditional`).
- Kubernetes: RBAC only; admission policies and NetworkPolicies are on the roadmap.
- Vulnerabilities: only CVE identifiers are enriched; EPSS and KEV change daily, so re-run regularly.
- ztlens is an analysis aid. Confirm critical findings with the platform's own tools.

## Background

ztlens implements ideas from the author's published research on Zero Trust architecture, compliance
automation and cloud incident response. It is an independent personal project, built only from public
documentation and public data, and is not affiliated with or endorsed by any employer, cloud provider,
CISA, FIRST or NIST.

## Citing

See [CITATION.cff](CITATION.cff). License: Apache-2.0.
