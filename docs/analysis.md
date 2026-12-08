# Analysis and scoring

Every JSON report includes a `posture` block:

- `score` – 0 to 100, higher is better: `100 × max(0, 1 − risk points / (10 × subjects analyzed))`.
  For multi-source reports each source is scored separately (`score_by_source`) and the overall score
  is their average, so thousands of dependencies cannot hide a critical cluster or pipeline problem.
- `risk_points` – sum of severity weights (critical 10, high 5, medium 2, low 0.5, info 0).
- `risk_points_by_source`, `risk_points_by_tenet` – where the risk sits (NIST SP 800-207 tenets 1–7).
- `riskiest_subjects` – the ten principals, workflows or packages carrying the most risk.

Subjects are what each source analyzes: RBAC subjects, workflow files, packages, scanned CVEs, IAM principals.

## Over time

Each finding has a stable fingerprint (rule, subject, message). `ztlens trend a.json b.json ...`
prints the score for each report and lists findings that are new, resolved or persisting between the last
two. `ztlens merge ... --history a.json b.json` embeds the score timeline so the dashboard can chart it.

The score is a heuristic for tracking direction, not a benchmark against other organizations.
