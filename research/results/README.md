# Helm RBAC study results

`helm-rbac-2026-12-08.json` is the aggregate output of `research/helm_rbac_study.py`
run in GitHub Actions on 2026-12-08 (run 48166169896). Only aggregate numbers are
kept here; per-chart rows are printed in the workflow log.

- 300 popular public Helm charts sampled from Artifact Hub; 186 rendered with default values.
- 113 rendered charts ship RBAC objects; 77.9% of those trigger at least one ztlens check.
- Most common: can read Secrets (64.6%), can exec into or create workloads (46.0%),
  can grant itself more RBAC rights (25.7%), nodes/proxy access (19.5%),
  cluster-wide wildcard or cluster-admin (9.7%).
- Median posture score of charts with RBAC: 60/100.

Caveats: default values only; a chart failing to render (required values, unreachable
repository) is excluded rather than counted as clean; a finding means the chart asks for
a powerful permission, not that it is exploitable.
