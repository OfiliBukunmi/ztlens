# Research

Reproducible studies that use ztlens on public data.

| Study | Script | Data source |
|---|---|---|
| RBAC over-privilege in public Helm charts | `helm_rbac_study.py` | Artifact Hub (most-starred Helm charts), rendered with default values |

Run locally (`pip install -e .[yaml]`, Helm 3 installed) or via the **research** workflow
(Actions tab → research → Run workflow), which uploads the CSV and summaries as an artifact.
Results are only published here after review; methodology limits are listed in each script.

## Publication

Ofili, B. (2026). *Who Can Read the Secrets? Measuring Kubernetes RBAC Privileges Requested by Popular
Helm Charts* (v1). Zenodo. https://doi.org/10.5281/zenodo.24989122 (CC BY 4.0)
