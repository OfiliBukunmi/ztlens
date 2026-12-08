# Input formats

## IAM export (`--iam`)

The unmodified output of:

```bash
aws iam get-account-authorization-details \
  --filter User Role Group LocalManagedPolicy AWSManagedPolicy --output json > iam.json
```

Including `AWSManagedPolicy` lets ztlens resolve AWS managed policies attached to principals.
URL-encoded policy documents are decoded automatically.

## Organization guardrails (`--org`, `--before`, `--after`)

Ordered list of layers from the root to the account. Every layer must allow an action for it to
be allowed; a Deny in any layer wins.

```json
{
  "scp_layers": [
    {"name": "root", "policies": [{"name": "FullAWSAccess", "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]},
    {"name": "ou-workloads", "policies": [{"name": "protect-telemetry", "document": {}}]},
    {"name": "account-111122223333", "policies": []}
  ],
  "rcp_layers": []
}
```

Gather the documents with `aws organizations list-policies-for-target --target-id <id> --filter SERVICE_CONTROL_POLICY`
and `aws organizations describe-policy --policy-id <id>` for the root, each parent OU, and the account.

## Workload requirements (`--requirements`)

Actions a workload must keep. ztlens raises ZTL007 when one is denied, and `org-diff` marks
changes that would remove one.

```json
{"requirements": [
  {"principal": "ci-deployer", "actions": ["cloudformation:CreateStack", "ec2:RunInstances"]},
  {"principal": "app-role", "actions": ["dynamodb:PutItem"], "resources": ["arn:aws:dynamodb:us-east-1:111122223333:table/orders"]}
]}
```

## Kubernetes (`ztlens k8s FILE...`)

Any mix of: a `kubectl ... -o json` List, single objects, or multi-document YAML manifests
(YAML needs `pip install ztlens[yaml]`). Non-RBAC documents are ignored, so the full output of
`helm template` can be passed directly. Built-in `system:` subjects and `kube-*` namespaces are
skipped unless `--include-system` is set; anonymous and all-authenticated groups are always checked.

## Vulnerabilities (`ztlens vulns FILE...`)

Accepted: Trivy JSON (`trivy ... -f json`), Grype JSON (`grype ... -o json`), CycloneDX JSON with a
`vulnerabilities` array, or any text containing CVE identifiers. Only CVE IDs are enriched.
Use `--kev` and `--epss` with local copies for reproducible or air-gapped runs.
