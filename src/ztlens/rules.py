"""Zero Trust checks over the effective permissions of each principal.

Every rule is mapped to the tenets of NIST SP 800-207 (Zero Trust Architecture,
Section 2.1) and to NIST SP 800-53 Rev. 5 controls so findings can feed compliance
evidence directly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable

from .evaluator import Outcome, evaluate
from .loader import Inventory, Principal

# NIST SP 800-207 Section 2.1 tenets (short form).
TENETS = {
    1: "All data sources and computing services are considered resources",
    2: "All communication is secured regardless of network location",
    3: "Access to individual resources is granted on a per-session basis",
    4: "Access is determined by dynamic policy",
    5: "The enterprise monitors the integrity and security posture of all assets",
    6: "Authentication and authorization are dynamic and strictly enforced before access",
    7: "The enterprise collects information to improve its security posture",
}


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    tenets: tuple[int, ...]
    nist_800_53: tuple[str, ...]
    remediation: str
    description: str
    source: str = "aws"
    references: tuple[str, ...] = ()


@dataclass
class Finding:
    rule: Rule
    principal: str
    message: str
    severity: Severity
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        from .frameworks import annotate
        return annotate({
            "rule_id": self.rule.id,
            "source": self.rule.source,
            "title": self.rule.title,
            "severity": self.severity.value,
            "principal": self.principal,
            "message": self.message,
            "evidence": self.evidence,
            "nist_800_207_tenets": list(self.rule.tenets),
            "nist_800_53": list(self.rule.nist_800_53),
            "remediation": self.rule.remediation,
            "references": list(self.rule.references),
        })


RULES: dict[str, Rule] = {}


def register(*rules: Rule) -> None:
    for r in rules:
        RULES[r.id] = r


register(*[
    Rule("ZTL001", "Effective full administrator access", Severity.HIGH, (3, 6),
         ("AC-6", "AC-6(5)"),
         "Replace Action '*' / Resource '*' grants with task-scoped policies; reserve "
         "administrator access for break-glass roles with MFA and session limits.",
         "Principal can perform any action on any resource after SCPs and boundaries."),
    Rule("ZTL002", "Potential privilege escalation path", Severity.HIGH, (3, 6),
         ("AC-6", "AC-6(10)", "AC-3"),
         "Remove one action from the path, scope iam:PassRole to specific role ARNs, or "
         "deny the path with a permissions boundary or SCP.",
         "Principal holds every permission in a publicly documented IAM escalation path."),
    Rule("ZTL003", "Service-wide wildcard on all resources", Severity.MEDIUM, (3, 4),
         ("AC-6",),
         "Enumerate the actions the workload uses (e.g. from CloudTrail or IAM last-accessed "
         "data) and scope Resource to specific ARNs.",
         "An Allow grants 'service:*' on Resource '*'."),
    Rule("ZTL004", "Allow with NotAction or NotResource", Severity.MEDIUM, (4,),
         ("AC-6", "AC-3"),
         "Rewrite as an explicit Allow list; NotAction with Allow grants every current and "
         "future action not listed.",
         "Inverse matching in an Allow statement is broad and grows as AWS adds actions."),
    Rule("ZTL005", "Role trust policy too open", Severity.CRITICAL, (6,),
         ("AC-3", "IA-2", "AC-17"),
         "Restrict Principal to specific accounts or roles and add aws:PrincipalOrgID, "
         "sts:ExternalId or aws:SourceArn conditions.",
         "A role can be assumed by any principal or by another account without a condition."),
    Rule("ZTL006", "Long-lived IAM user with permissions", Severity.LOW, (3, 6),
         ("IA-2", "IA-5", "AC-2"),
         "Move humans to federated SSO and workloads to IAM roles so access is granted per "
         "session with temporary credentials.",
         "IAM users have standing credentials rather than per-session access."),
    Rule("ZTL007", "Required access blocked by guardrail", Severity.HIGH, (4, 6),
         ("CM-3", "CM-4", "AC-3"),
         "Adjust the blocking SCP, RCP, boundary or identity policy, or update the "
         "workload's declared requirements, before deploying the change.",
         "A workload's declared required action is denied; deploying causes an outage."),
    Rule("ZTL008", "Security telemetry can be disabled", Severity.MEDIUM, (5, 7),
         ("AU-9", "AU-6", "SI-4"),
         "Deny these actions in an SCP for all principals except a dedicated security role.",
         "Principal can stop or delete logging and detection services."),
])

# Publicly documented escalation paths (Rhino Security Labs, "AWS IAM Privilege
# Escalation - Methods and Mitigation", and subsequent community research).
ESCALATION_PATHS: list[tuple[str, tuple[str, ...]]] = [
    ("Create a new default policy version", ("iam:CreatePolicyVersion",)),
    ("Switch default policy version", ("iam:SetDefaultPolicyVersion",)),
    ("Pass role to EC2", ("iam:PassRole", "ec2:RunInstances")),
    ("Create access key for another user", ("iam:CreateAccessKey",)),
    ("Create console password for another user", ("iam:CreateLoginProfile",)),
    ("Change another user's console password", ("iam:UpdateLoginProfile",)),
    ("Attach policy to user", ("iam:AttachUserPolicy",)),
    ("Attach policy to group", ("iam:AttachGroupPolicy",)),
    ("Attach policy to role", ("iam:AttachRolePolicy", "sts:AssumeRole")),
    ("Put inline user policy", ("iam:PutUserPolicy",)),
    ("Put inline group policy", ("iam:PutGroupPolicy",)),
    ("Put inline role policy", ("iam:PutRolePolicy", "sts:AssumeRole")),
    ("Add user to group", ("iam:AddUserToGroup",)),
    ("Rewrite role trust policy", ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole")),
    ("Pass role to new Lambda and invoke", ("iam:PassRole", "lambda:CreateFunction",
                                            "lambda:InvokeFunction")),
    ("Pass role to new Lambda via event source", ("iam:PassRole", "lambda:CreateFunction",
                                                  "lambda:CreateEventSourceMapping")),
    ("Update existing Lambda code", ("lambda:UpdateFunctionCode",)),
    ("Pass role to Glue dev endpoint", ("iam:PassRole", "glue:CreateDevEndpoint")),
    ("Update Glue dev endpoint", ("glue:UpdateDevEndpoint",)),
    ("Pass role to CloudFormation", ("iam:PassRole", "cloudformation:CreateStack")),
    ("Pass role to Data Pipeline", ("iam:PassRole", "datapipeline:CreatePipeline",
                                    "datapipeline:PutPipelineDefinition")),
    ("Delete own permissions boundary", ("iam:DeleteRolePermissionsBoundary",)),
    ("Delete user permissions boundary", ("iam:DeleteUserPermissionsBoundary",)),
]

TELEMETRY_ACTIONS = (
    "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:PutEventSelectors",
    "guardduty:DeleteDetector", "guardduty:UpdateDetector",
    "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
    "securityhub:DisableSecurityHub", "logs:DeleteLogGroup",
    "organizations:LeaveOrganization",
)

# Probes that together indicate "can do anything".
ADMIN_PROBES = ("iam:CreateUser", "iam:AttachRolePolicy", "iam:PassRole", "ec2:RunInstances",
                "s3:DeleteBucket", "kms:ScheduleKeyDeletion", "lambda:UpdateFunctionCode")


def _permits(p: Principal, action: str) -> bool:
    return evaluate(p.context, action).outcome.permits


def _is_admin_literal(p: Principal) -> list[str]:
    hits = []
    for pol in p.context.identity_policies:
        for st in pol.statements:
            if st.is_allow and "*" in st.actions and st.resource_coverage(None) == "all":
                hits.append(pol.source or pol.name)
    return hits


def _escalation_hits(p: Principal):
    for name, actions in ESCALATION_PATHS:
        decisions = [evaluate(p.context, a) for a in actions]
        if all(d.outcome.permits for d in decisions):
            yield name, decisions


def check_admin(p: Principal) -> Iterable[Finding]:
    sources = _is_admin_literal(p)
    if not sources:
        return
    blocked = [a for a in ADMIN_PROBES if not _permits(p, a)]
    paths = [name for name, _ in _escalation_hits(p)]
    evidence = [f"admin grant: {s}" for s in sources]
    evidence += [f"blocked by guardrail: {a}" for a in blocked]
    if paths:
        evidence.append(f"{len(paths)} escalation paths also open (not listed separately)")
    if len(blocked) * 2 >= len(ADMIN_PROBES):
        yield Finding(RULES["ZTL001"], p.arn,
                      f"{p.name} has Action '*' but guardrails block {len(blocked)} of "
                      f"{len(ADMIN_PROBES)} sensitive probes, so effective access is reduced",
                      Severity.MEDIUM, evidence)
    else:
        yield Finding(RULES["ZTL001"], p.arn,
                      f"{p.name} is an effective administrator"
                      + (f" ({len(blocked)} probe(s) blocked by guardrails)" if blocked else
                         "; no SCP or boundary limits it"),
                      Severity.HIGH, evidence)


def check_escalation(p: Principal) -> Iterable[Finding]:
    if _is_admin_literal(p):
        return  # folded into the ZTL001 administrator finding
    for name, decisions in _escalation_hits(p):
        conditional = any(d.outcome == Outcome.CONDITIONAL for d in decisions)
        yield Finding(
            RULES["ZTL002"], p.arn,
            f"{p.name} can escalate privileges: {name}"
            + (" (subject to conditions)" if conditional else ""),
            Severity.MEDIUM if conditional else Severity.HIGH,
            [f"{d.action}: {d.reason}" for d in decisions],
        )


def check_service_wildcards(p: Principal) -> Iterable[Finding]:
    for pol in p.context.identity_policies:
        for st in pol.statements:
            if not st.is_allow or st.resource_coverage(None) != "all":
                continue
            for a in st.actions:
                if a != "*" and a.endswith(":*") and _permits(p, a.replace("*", "Get")):
                    yield Finding(RULES["ZTL003"], p.arn,
                                  f"{p.name} is granted {a} on all resources",
                                  RULES["ZTL003"].severity, [f"policy: {pol.source}"])


def check_inverse(p: Principal) -> Iterable[Finding]:
    for pol in p.context.identity_policies:
        for st in pol.statements:
            if st.is_allow and (st.not_actions or st.not_resources):
                kind = "NotAction" if st.not_actions else "NotResource"
                yield Finding(RULES["ZTL004"], p.arn,
                              f"{p.name} has an Allow with {kind} in {pol.name}",
                              RULES["ZTL004"].severity,
                              [f"policy: {pol.source}", f"sid: {st.sid or '-'}"])


_SAFE_TRUST_KEYS = {"sts:externalid", "aws:principalorgid", "aws:sourcearn",
                    "aws:sourceaccount", "aws:principalarn", "aws:principalorgpaths"}


def _condition_keys(conditions: dict) -> set[str]:
    return {k.lower() for block in conditions.values() for k in block}


def check_trust(p: Principal) -> Iterable[Finding]:
    if p.kind != "role" or not p.trust_policy:
        return
    own_account = p.arn.split(":")[4] if p.arn.count(":") >= 5 else ""
    for st in p.trust_policy.statements:
        if not st.is_allow:
            continue
        principals = st.principals
        aws = []
        if principals == "*":
            aws = ["*"]
        elif isinstance(principals, dict):
            raw = principals.get("AWS", [])
            aws = raw if isinstance(raw, list) else [raw]
        guarded = bool(_condition_keys(st.conditions) & _SAFE_TRUST_KEYS)
        for who in aws:
            if who == "*" and not guarded:
                yield Finding(RULES["ZTL005"], p.arn,
                              f"Role {p.name} can be assumed by any AWS principal",
                              Severity.CRITICAL, [f"trust principal: {who}"])
            elif who != "*" and own_account and own_account not in who and not guarded:
                yield Finding(RULES["ZTL005"], p.arn,
                              f"Role {p.name} trusts external principal {who} without "
                              "ExternalId/OrgID/SourceArn conditions (confused deputy risk)",
                              Severity.MEDIUM, [f"trust principal: {who}"])


def check_users(p: Principal) -> Iterable[Finding]:
    if p.kind != "user":
        return
    if any(st.is_allow for pol in p.context.identity_policies for st in pol.statements):
        yield Finding(RULES["ZTL006"], p.arn,
                      f"IAM user {p.name} holds standing permissions",
                      RULES["ZTL006"].severity,
                      [f"policies: {len(p.context.identity_policies)}",
                       f"groups: {', '.join(p.groups) or '-'}"])


def check_telemetry(p: Principal) -> Iterable[Finding]:
    able = [a for a in TELEMETRY_ACTIONS if _permits(p, a)]
    if able:
        yield Finding(RULES["ZTL008"], p.arn,
                      f"{p.name} can disable security telemetry ({len(able)} actions)",
                      RULES["ZTL008"].severity, able)


def check_requirements(inv: Inventory, requirements: dict | None) -> list[Finding]:
    """Requirements file: {"requirements": [{"principal": arn|name, "actions": [...],
    "resources": [...optional...]}]}"""
    findings: list[Finding] = []
    for req in (requirements or {}).get("requirements", []):
        p = inv.by_name(req["principal"])
        if p is None:
            inv.warnings.append(f"requirement references unknown principal {req['principal']}")
            continue
        for action in req.get("actions", []):
            for resource in req.get("resources") or [None]:
                d = evaluate(p.context, action, resource)
                if not d.outcome.permits:
                    findings.append(Finding(
                        RULES["ZTL007"], p.arn,
                        f"{p.name} requires {action}"
                        + (f" on {resource}" if resource else "")
                        + f" but it is blocked by {d.blocking_gate}",
                        RULES["ZTL007"].severity, [d.reason],
                    ))
    return findings


PRINCIPAL_CHECKS: list[Callable[[Principal], Iterable[Finding]]] = [
    check_admin, check_escalation, check_service_wildcards, check_inverse,
    check_trust, check_users, check_telemetry,
]


def run_all(inv: Inventory, requirements: dict | None = None,
            disabled: set[str] | None = None) -> list[Finding]:
    disabled = disabled or set()
    findings: list[Finding] = []
    for p in inv.principals:
        for check in PRINCIPAL_CHECKS:
            findings.extend(check(p))
    findings.extend(check_requirements(inv, requirements))
    findings = [f for f in findings if f.rule.id not in disabled]
    findings.sort(key=lambda f: (-f.severity.rank, f.rule.id, f.principal))
    return findings
