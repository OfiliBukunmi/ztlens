# Roadmap

- **v0.1 (now):** layered evaluation, eight Zero Trust checks, org-diff, explain, SARIF, GitHub Action, dashboard.
- **v0.2:** resource-based policies (S3, KMS, SQS, Lambda) and cross-account reachability; full action
  catalog from the public AWS Service Authorization Reference for exact wildcard expansion.
- **v0.3:** condition-key evaluation for common keys (aws:PrincipalOrgID, aws:SourceIp, aws:RequestedRegion,
  aws:MultiFactorAuthPresent); CISA Zero Trust Maturity Model identity-pillar scoring.
- **v0.4:** policy drift over time from successive exports; OSCAL assessment-results output.
- **Research:** a published evaluation of detection accuracy against a labelled corpus of synthetic
  misconfigurations.
