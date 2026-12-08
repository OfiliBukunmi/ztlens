"""Plain-language explanations for every rule.

Each entry gives readers of different backgrounds what they need:
  plain   - what the finding means, without jargon
  impact  - why it matters to the organization
  steps   - how to fix it, in order
  example - a short before/after or command (optional)
"""

from __future__ import annotations

EXPLAIN: dict[str, dict] = {
    # ---------------- Kubernetes ----------------
    "K8S001": {
        "plain": "This account has full control of the whole cluster: it can read, change or delete anything, including other people's applications and passwords.",
        "impact": "If this account's credentials leak, or the application using it is hacked, an attacker owns every workload and secret in the cluster.",
        "steps": ["Find out what the account actually needs to do (check audit logs or ask the owning team).",
                  "Create a Role limited to those resources and verbs, in the namespaces it works in.",
                  "Bind the new Role and remove the cluster-admin or wildcard binding.",
                  "Keep cluster-admin for a small break-glass group protected by MFA."],
        "example": "kubectl create role app-reader --verb=get,list --resource=configmaps -n shop\nkubectl delete clusterrolebinding <wide-binding>",
    },
    "K8S002": {
        "plain": "This account can give itself (or others) more power than it was meant to have.",
        "impact": "A limited account becomes an administrator in one step, bypassing the access reviews the organization relies on.",
        "steps": ["Remove the escalate, bind and impersonate verbs, and token or certificate-approval rights, from this role.",
                  "If a controller genuinely needs them, restrict them with resourceNames to the exact roles it manages.",
                  "Alert on use of these verbs in the Kubernetes audit log."],
        "example": "rules:\n- apiGroups: [rbac.authorization.k8s.io]\n  resources: [roles]\n  verbs: [bind]\n  resourceNames: [app-reader]   # only this role",
    },
    "K8S003": {
        "plain": "This account can read stored passwords, API keys and certificates (Kubernetes Secrets).",
        "impact": "Reading Secrets usually means reaching databases, cloud accounts and third-party services, so one weak application exposes many systems.",
        "steps": ["Confirm whether the workload really needs to read Secrets through the API (most only need them mounted).",
                  "Limit access to named Secrets with resourceNames and to its own namespace.",
                  "Avoid list and watch on secrets: they return every Secret's contents.",
                  "Consider an external secrets manager with short-lived credentials."],
        "example": "- apiGroups: [\"\"]\n  resources: [secrets]\n  resourceNames: [shop-db]\n  verbs: [get]",
    },
    "K8S004": {
        "plain": "This account can start new programs in the cluster or open a shell inside running ones.",
        "impact": "Running code in the cluster lets an attacker use whatever identity and data the target pod has, and move to other systems from there.",
        "steps": ["Give workload creation only to the deployment pipeline's identity.",
                  "Remove pods/exec and pods/attach from day-to-day roles; grant them temporarily for debugging.",
                  "Enforce Pod Security Admission at the 'restricted' level so new pods cannot run privileged."],
        "example": "kubectl label ns shop pod-security.kubernetes.io/enforce=restricted",
    },
    "K8S005": {
        "plain": "Anyone who can reach the cluster, even without logging in (or anyone with any login), is given permissions.",
        "impact": "This removes authentication as a barrier: an internet scanner or any low-privilege user can use these permissions.",
        "steps": ["Delete bindings to system:anonymous, system:unauthenticated and system:authenticated, except Kubernetes' built-in discovery roles.",
                  "Run the API server with --anonymous-auth=false where possible.",
                  "Grant access to named groups from your identity provider instead."],
        "example": "kubectl get clusterrolebindings -o json | jq '.items[] | select(.subjects[]?.name==\"system:authenticated\") | .metadata.name'",
    },
    "K8S006": {
        "plain": "The 'default' service account has permissions, so every program in this namespace that does not ask for a specific identity gets them automatically.",
        "impact": "Permissions spread silently to workloads nobody intended to trust.",
        "steps": ["Create a dedicated service account per application and move the binding to it.",
                  "Remove bindings from the default service account.",
                  "Set automountServiceAccountToken: false on the default account."],
        "example": "kubectl patch sa default -n shop -p '{\"automountServiceAccountToken\": false}'",
    },
    "K8S007": {
        "plain": "This account can talk directly to the agent that runs containers on each server, going around normal security checks.",
        "impact": "Commands sent this way are not checked by admission controls and are easy to miss in logs, a known route to taking over nodes.",
        "steps": ["Remove nodes/proxy from the role.",
                  "If a monitoring tool needs node metrics, use the metrics API or a read-only endpoint instead."],
    },
    # ---------------- GitHub Actions ----------------
    "GHA001": {
        "plain": "A workflow that holds the repository's secrets runs code submitted by an outside contributor.",
        "impact": "Anyone can open a pull request that steals deploy keys, cloud credentials or publishing tokens; this is how several real supply-chain attacks started.",
        "steps": ["Do not check out the pull request's code in pull_request_target or workflow_run jobs.",
                  "Build and test untrusted code in a plain pull_request workflow that has no secrets.",
                  "If results must be posted back, pass them as artifacts to a separate privileged workflow that never runs the code."],
        "example": "on: pull_request          # not pull_request_target\npermissions:\n  contents: read",
    },
    "GHA002": {
        "plain": "Text that anyone can write (an issue title, a comment, a branch name) is pasted straight into a command the build server runs.",
        "impact": "An attacker can type commands into a title or comment and have them run with the workflow's access, including its secrets.",
        "steps": ["Move the value into an environment variable.",
                  "Reference the variable in quotes inside the script instead of using ${{ }} directly.",
                  "Treat every github.event field that users control as untrusted."],
        "example": "- env:\n    TITLE: ${{ github.event.pull_request.title }}\n  run: echo \"$TITLE\"",
    },
    "GHA003": {
        "plain": "The workflow uses other people's automation by a version label that its owner can silently change.",
        "impact": "If that project is compromised, the next run of your workflow executes the attacker's code, as happened with tj-actions/changed-files and trivy-action.",
        "steps": ["Replace each tag (like @v4) with the full 40-character commit SHA it points to, keeping the tag as a comment.",
                  "Let Dependabot or Renovate propose SHA updates so pinning stays maintained.",
                  "Prefer actions from verified publishers and review new ones before adoption."],
        "example": "- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
    },
    "GHA004": {
        "plain": "The automatic access key that every workflow run receives can change the repository, not just read it.",
        "impact": "Any bug or compromised step in the workflow can push code, change releases or alter settings.",
        "steps": ["Add 'permissions: contents: read' at the top of the workflow.",
                  "Grant write permissions only in the specific job that needs them.",
                  "Set the repository or organization default token permission to read-only."],
        "example": "permissions:\n  contents: read\njobs:\n  release:\n    permissions:\n      contents: write",
    },
    "GHA005": {
        "plain": "Pull requests from strangers can run code on a machine the organization owns and keeps running.",
        "impact": "Attackers can install persistent malware on that machine and reach the internal network or credentials stored on it.",
        "steps": ["Run fork pull requests only on GitHub-hosted runners.",
                  "If self-hosted runners are required, make them ephemeral (one job, then destroyed) and isolated from internal networks.",
                  "Require approval before workflows run for first-time contributors."],
    },
    "GHA006": {
        "plain": "The build downloads a script from the internet and runs it immediately without checking it.",
        "impact": "If that website or its network path is compromised, the build runs whatever the attacker serves, with access to the build's secrets.",
        "steps": ["Download to a file first.", "Verify a published checksum or signature.", "Then run it, or install from a package manager instead."],
        "example": "curl -fsSLo install.sh https://example.com/install.sh\necho \"<sha256>  install.sh\" | sha256sum -c -\nbash install.sh",
    },
    "GHA007": {
        "plain": "This workflow uses a tool that attackers hijacked in a real, publicly reported attack tracked by the U.S. Cybersecurity and Infrastructure Security Agency (CISA).",
        "impact": "Workflows that ran during the attack window may have leaked every secret they could read; those credentials must be assumed stolen.",
        "steps": ["Remove the action or pin it to a commit verified as safe by the maintainer's advisory.",
                  "Check workflow runs during the compromise window for unexpected output in the logs.",
                  "Rotate every secret and token those workflows could access.",
                  "Record the incident and lessons learned (NIST SP 800-61r3)."],
    },
    # ---------------- Vulnerabilities / dependencies ----------------
    "VUL001": {
        "plain": "This software has a security flaw that attackers are already using in real attacks, according to CISA's Known Exploited Vulnerabilities list.",
        "impact": "These flaws are the ones most likely to be used against you; U.S. federal agencies must fix them by a set deadline (BOD 22-01).",
        "steps": ["Upgrade to the fixed version, or apply the vendor's mitigation listed in the catalog.",
                  "Prioritize internet-facing systems first.",
                  "If the fix was late, check for signs of compromise before closing the issue."],
    },
    "VUL002": {
        "plain": "This flaw is not yet confirmed as attacked, but statistics (FIRST EPSS) say it is likely to be exploited soon.",
        "impact": "Fixing it in the next cycle avoids it becoming an emergency later.",
        "steps": ["Schedule the upgrade in the next patch cycle.", "Re-check weekly: EPSS scores and CISA's list change daily."],
    },
    "VUL003": {
        "plain": "This flaw is rated critical in theory, but there is no sign of attackers using it.",
        "impact": "Real but lower urgency: fix on the normal schedule so effort goes first to flaws attackers actually use.",
        "steps": ["Plan the upgrade in routine maintenance.", "Watch for it appearing on CISA's list."],
    },
    "VUL004": {
        "plain": "A third-party software library used by this project has a published security problem.",
        "impact": "Applications inherit their libraries' weaknesses; outdated libraries are one of the most common ways in.",
        "steps": ["Upgrade to a 'fixed in' version shown in the evidence.",
                  "Re-run your tests and ztlens deps to confirm.",
                  "Keep a lockfile and enable automated dependency updates."],
        "example": "pip install 'jinja2>=3.1.6'   # or: npm install lodash@latest",
    },
    # ---------------- AWS add-on ----------------
    "ZTL001": {"plain": "This cloud identity can do anything in the account.", "impact": "Its compromise means total loss of the account's data and services.",
               "steps": ["Replace administrator access with task-specific policies.", "Keep a separate, MFA-protected break-glass role."]},
    "ZTL002": {"plain": "This identity can grant itself more permissions.", "impact": "Limited access becomes administrator access.",
               "steps": ["Remove one permission from the escalation path.", "Scope iam:PassRole to specific roles.", "Add a permissions boundary."]},
    "ZTL003": {"plain": "This identity has every permission of a service on every resource.", "impact": "Access is far wider than any single task needs.",
               "steps": ["List the actions actually used (CloudTrail).", "Replace 'service:*' with those actions and specific resources."]},
    "ZTL004": {"plain": "A policy grants 'everything except' a list, so it grows automatically when new features appear.", "impact": "Permissions expand without anyone approving them.",
               "steps": ["Rewrite as an explicit list of allowed actions."]},
    "ZTL005": {"plain": "Outsiders, or another account without safeguards, can take on this role.", "impact": "Someone outside the organization can act inside the account.",
               "steps": ["Limit who can assume the role.", "Add ExternalId, organization or source conditions."]},
    "ZTL006": {"plain": "A person or program uses permanent credentials instead of temporary ones.", "impact": "Leaked permanent keys work until someone notices.",
               "steps": ["Move people to single sign-on.", "Move programs to roles with temporary credentials."]},
    "ZTL007": {"plain": "A planned rule change would block something an application needs.", "impact": "Deploying the change would cause an outage.",
               "steps": ["Adjust the rule or the application's declared needs before deploying."]},
    "ZTL008": {"plain": "This identity can switch off security logging or threat detection.", "impact": "An attacker could hide their activity.",
               "steps": ["Deny these actions for everyone except a dedicated security role, using an organization policy."]},
}


def explanation(rule_id: str) -> dict:
    return EXPLAIN.get(rule_id, {})
