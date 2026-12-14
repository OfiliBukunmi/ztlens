# ztlens

**Zero Trust posture analysis for cloud-native systems, from your configs and free public security data, mapped to NIST SP 800-207.**

Zero Trust asks, for every resource: *who can reach it*, *what runs there*, and *how exposed is it*.
ztlens answers those questions across the layers of a modern stack and combines the results into
one scored report:

| Source | Command | Input | What it finds |
|---|---|---|---|
| **Kubernetes RBAC** | `ztlens k8s` | `kubectl ... -o json` export, or manifests / `helm template` output | cluster-admin and wildcard bindings, escalation verbs (escalate, bind, impersonate, token minting, CSR approval), Secret readers, exec/workload creation, nodes/proxy, anonymous or all-authenticated grants, default service accounts |
| **CI/CD (GitHub Actions)** | `ztlens gha` | a repository or `.github/workflows/` | pwn-request patterns, script injection from untrusted input, unpinned actions, excessive token permissions, self-hosted runners exposed to forks, `curl \| sh` |
| **Open-source dependencies** | `ztlens deps` | CycloneDX/SPDX SBOM, `requirements.txt`, `package-lock.json` | advisories from **OSV.dev** (GitHub, PyPI, npm, Go, Maven, crates.io and more), prioritized with KEV and EPSS, with fixed versions |
| **Vulnerability scans** | `ztlens vulns` | Trivy, Grype or CycloneDX results, or a CVE list | priority from the **CISA Known Exploited Vulnerabilities** catalog, **FIRST EPSS** and **NIST NVD** |
| AWS IAM *(optional add-on)* | `ztlens aws` | IAM authorization export + SCP layers | effective administrators, escalation paths, guardrail-change impact (`org-diff`) |

Every finding is mapped to **NIST SP 800-207** tenets, **NIST CSF 2.0** subcategories and **NIST SP 800-53**
controls, flagged where **SP 800-207A** (cloud-native workload identity) applies, and, where it may indicate a
compromise, given **SP 800-61r3** incident-response steps. ztlens also recognizes recent CISA-tracked attacks,
such as the hijacked tj-actions/changed-files and trivy-action GitHub Actions, and names CISA Emergency
Directives and overdue KEV deadlines. See [policy alignment](docs/policy-alignment.md).

On top of the findings ztlens computes a **posture score** (overall, per source and per NIST SP 800-207
tenet), ranks the **riskiest subjects**, and tracks **new and resolved findings over time**.

Configuration analysis is offline: ztlens needs no cluster or cloud credentials. Only `deps` and `vulns`
contact the network, to read public feeds, and both accept local copies for air-gapped use.

## Install

```bash
pip install "ztlens[yaml]"
```

## Quick start

```bash
ztlens k8s rbac.json                         # or: helm template rel repo/chart | ztlens k8s /dev/stdin
ztlens gha .                                 # scan this repo's workflows
ztlens deps requirements.txt                 # OSV + KEV + EPSS
ztlens vulns trivy.json --nvd                # KEV + EPSS + NVD

ztlens merge k8s.json gha.json deps.json -o report.json        # one scored report
ztlens trend last-week.json report.json                          # what changed
ztlens plan report.json                                         # fix-first plan, ranked by score gain
ztlens history report.json --history history.json --label 2026-12-14  # posture over time
```

All analysis commands write `json`, `markdown` or `sarif` (GitHub code scanning) and exit non-zero when
findings reach `--fail-on` (default `high`).

## Checks

| Rule | Source | Finding | NIST 800-207 tenets | NIST 800-53 |
|---|---|---|---|---|
| K8S001 | Kubernetes | Cluster-wide wildcard or cluster-admin | 3, 6 | AC-6, AC-6(5) |
| K8S002 | Kubernetes | RBAC escalation verb | 3, 6 | AC-6, AC-6(10) |
| K8S003 | Kubernetes | Can read Secrets | 1, 3 | AC-6, SC-28 |
| K8S004 | Kubernetes | Can exec into or create workloads | 3, 6 | AC-6, CM-7 |
| K8S005 | Kubernetes | Anonymous or all-authenticated access | 6 | AC-3, IA-2, AC-14 |
| K8S006 | Kubernetes | Default service account has permissions | 3 | AC-6, IA-9 |
| K8S007 | Kubernetes | nodes/proxy (kubelet) access | 6 | AC-6, AC-3 |
| GHA001 | GitHub Actions | Untrusted PR code runs with secrets (pwn request) | 6 | SR-11, CM-7, AC-6 |
| GHA002 | GitHub Actions | Script injection from untrusted input | 6 | SI-10, SR-11 |
| GHA003 | GitHub Actions | Action not pinned to a commit SHA | 5 | SR-3, SR-11, SI-7 |
| GHA004 | GitHub Actions | Excessive GITHUB_TOKEN permissions | 3 | AC-6 |
| GHA005 | GitHub Actions | Self-hosted runner exposed to pull requests | 1, 6 | CM-7, SC-7 |
| GHA006 | GitHub Actions | Remote script piped to a shell | 5 | SI-7, SR-11 |
| GHA007 | GitHub Actions | Uses an action compromised in a CISA-tracked supply-chain attack | 5, 7 | SR-3, SR-11, SI-7, IR-4 |
| VUL001 | Vulnerabilities | Known exploited (CISA KEV) | 5, 7 | RA-5, SI-2, RA-3 |
| VUL002 | Vulnerabilities | High exploitation likelihood (EPSS) | 5, 7 | RA-5, SI-2 |
| VUL003 | Vulnerabilities | Critical CVSS, no observed exploitation | 5 | RA-5, SI-2 |
| VUL004 | Dependencies | Vulnerable open-source dependency (OSV) | 5 | RA-5, SI-2, SR-3 |
| ZTL001–008 | AWS add-on | See [docs/aws.md](docs/aws.md) | 3–7 | AC-6, AC-3, AU-9, … |

ztlens runs its own `gha` checks on this repository in CI and passes them.

## Posture score

`score = 100 × max(0, 1 − risk points / (10 × subjects))`, with risk points critical 10, high 5,
medium 2, low 0.5. It is a transparent heuristic for tracking direction over time, not an industry
standard. See [docs/analysis.md](docs/analysis.md).

## GitHub Action

```yaml
- uses: OfiliBukunmi/ztlens@main
  with:
    command: gha          # or k8s, deps, vulns, aws
    args: .
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ztlens.sarif
```

## Dashboard

**Live dashboard: https://ofilibukunmi.github.io/ztlens/** (adoption statistics, updated daily: https://ofilibukunmi.github.io/ztlens/adoption.html) – opens with a sample scan of real public
inputs only, rebuilt weekly: the RBAC of 20 of the most-starred Helm charts on Artifact Hub, the CI
workflows of 10 widely used projects (NetBox, Sentry, Jitsi Meet, Argo CD, Prometheus, Grafana, Helm,
Apache Airflow, Home Assistant, Django) and the dependency lockfiles of three of them, all pinned to
exact versions, checked against live OSV, KEV and EPSS data. Open any ztlens JSON report to analyze your own; it is
read in the browser and never uploaded.

**Posture insights: https://ofilibukunmi.github.io/ztlens/insights.html** – a fix-first path that groups
findings into concrete changes (upgrade one package, apply one rule's fix everywhere), puts known
exploited vulnerabilities and compromised actions first as CISA BOD 22-01 asks, and shows the posture
score after each step; a heatmap of where each source breaks the NIST SP 800-207 tenets; and posture,
new and resolved findings across weekly scans. Every finding explains what it means, why it matters and how to
fix it, step by step. Shows the posture score, findings by source, severity and tenet,
riskiest subjects and, when history is merged in, the score over time.

## Research

[`research/`](research/) holds reproducible studies that apply ztlens to public data, starting with
RBAC over-privilege across the most-starred public Helm charts.

The Helm study is published as:

> Ofili, B. (2026). *Who Can Read the Secrets? Measuring Kubernetes RBAC Privileges Requested by
> Popular Helm Charts* (v1). Zenodo. https://doi.org/10.5281/zenodo.24989122

Of 113 popular charts that ship RBAC, 77.9% request at least one permission flagged by ztlens, most often
read access to Secrets (64.6%). Aggregate results: [`research/results/`](research/results/).

## Documentation

[Input formats](docs/input-formats.md) · [Data sources](docs/data-sources.md) · [Policy alignment](docs/policy-alignment.md) ·
[Analysis and scoring](docs/analysis.md) · [AWS add-on](docs/aws.md) · [Roadmap](docs/roadmap.md)

## Limitations

- Kubernetes: RBAC only; NetworkPolicy and Pod Security are on the roadmap.
- Dependencies/vulnerabilities: KEV and EPSS match CVE identifiers; advisories without a CVE alias are
  ranked by their OSV severity. Feeds change daily, so re-run regularly.
- ztlens is an analysis aid; confirm critical findings with the platform's own tools.

## Background

ztlens implements ideas from the author's published research on Zero Trust architecture, compliance
automation and cloud incident response. It is an independent personal project built only from public
documentation and public data, and is not affiliated with or endorsed by any employer, cloud provider,
GitHub, CISA, FIRST, Google/OpenSSF or NIST.

## Citing

See [CITATION.cff](CITATION.cff). License: Apache-2.0.
