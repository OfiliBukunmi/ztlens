# ztlens

**Offline Zero Trust analysis of AWS IAM, SCP and permissions-boundary policies, mapped to NIST SP 800-207.**

Most IAM linters read one policy at a time. Real access is decided by several layers at once:
identity policies, group policies, permissions boundaries, and every Service Control Policy from the
organization root down to the account. ztlens models those layers together, using the publicly
documented AWS policy evaluation logic, and answers three questions practitioners keep asking:

1. **Who can effectively do too much?** Administrators, privilege-escalation paths, service-wide
   wildcards, and principals that can switch off security telemetry, *after* guardrails are applied.
2. **Will this guardrail change break production?** `ztlens org-diff` shows every access path a
   proposed SCP removes or adds, and highlights the ones a workload has declared it needs.
3. **Why was this request denied?** `ztlens explain` names the exact layer that blocks an action.

ztlens runs entirely on JSON you export yourself. It needs no cloud credentials and makes no network calls.

## Install

```bash
pip install ztlens          # once published; until then:
pip install git+https://github.com/OfiliBukunmi/ztlens
```

## Quick start

```bash
aws iam get-account-authorization-details --output json > iam.json
ztlens scan --iam iam.json --org org.json --format markdown
ztlens explain --iam iam.json --org org.json --principal app-role --action s3:PutObject
ztlens org-diff --iam iam.json --before org.json --after org-proposed.json --requirements req.json
```

Try it on the synthetic fixtures in `tests/fixtures/`. See [docs/input-formats.md](docs/input-formats.md)
for the `org.json` and requirements formats.

## Checks

| Rule | Finding | NIST SP 800-207 tenets | NIST SP 800-53 |
|---|---|---|---|
| ZTL001 | Effective full administrator access | 3, 6 | AC-6, AC-6(5) |
| ZTL002 | Potential privilege escalation path (23 public techniques) | 3, 6 | AC-6, AC-6(10), AC-3 |
| ZTL003 | Service-wide wildcard on all resources | 3, 4 | AC-6 |
| ZTL004 | Allow with NotAction or NotResource | 4 | AC-6, AC-3 |
| ZTL005 | Role trust policy open to anyone or to other accounts without conditions | 6 | AC-3, IA-2, AC-17 |
| ZTL006 | Long-lived IAM user with standing permissions | 3, 6 | IA-2, IA-5, AC-2 |
| ZTL007 | Declared workload access blocked by a guardrail | 4, 6 | CM-3, CM-4, AC-3 |
| ZTL008 | Security telemetry (CloudTrail, GuardDuty, Config, Security Hub) can be disabled | 5, 7 | AU-9, AU-6, SI-4 |

Outputs: JSON, Markdown, and SARIF 2.1.0 for GitHub code scanning.

## In CI

```yaml
- uses: OfiliBukunmi/ztlens@v0.1.0
  with:
    iam: exports/iam.json
    org: exports/org.json
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ztlens.sarif
```

## Dashboard

`docs/dashboard/` is a static page (published with GitHub Pages) that visualizes a ztlens JSON
report in the browser. Reports are read locally and never uploaded.

## How the evaluation works

See [docs/evaluation-model.md](docs/evaluation-model.md). In short: explicit Deny anywhere wins;
every SCP/RCP layer, the permissions boundary and session policies must each allow; then an identity
policy must allow. Statements with Conditions produce a `conditional` result rather than a guess.

## Limitations (v0.1)

- AWS only. Resource-based policy grants and condition-key resolution are not modelled yet.
- Wildcard actions are probed against a fixed set of sensitive actions rather than a full action catalog.
- Results are an analysis aid, not a guarantee; confirm critical findings with the IAM policy simulator.

## Background

ztlens implements ideas from the author's published research on Zero Trust architecture and
policy verification for cloud environments. It is an independent personal project and is not
affiliated with or endorsed by any employer or cloud provider.

## Citing

See [CITATION.cff](CITATION.cff).

## License

Apache-2.0
