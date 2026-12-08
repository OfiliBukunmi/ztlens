"""Offline model of the documented AWS policy evaluation logic (single account).

Reference (public): "Policy evaluation logic" in the AWS IAM User Guide,
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html

Order modelled:
  1. An explicit Deny in any applicable policy wins.
  2. Every SCP layer (root -> OUs -> account) must contain an Allow.
  3. Every RCP layer must contain an Allow (when RCPs are supplied).
  4. The permissions boundary, if any, must contain an Allow.
  5. Session policies, if any, must contain an Allow.
  6. An identity-based policy must contain an Allow.

Conditions are not resolved (they depend on request context); any statement that
carries a Condition makes the outcome CONDITIONAL so that results stay honest.
Resource-based policy grants are out of scope for milestone 1.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .policy import Policy, Statement


class Outcome(str, Enum):
    ALLOW = "allow"
    CONDITIONAL = "conditional"
    IMPLICIT_DENY = "implicit_deny"
    EXPLICIT_DENY = "explicit_deny"

    @property
    def permits(self) -> bool:
        return self in (Outcome.ALLOW, Outcome.CONDITIONAL)


@dataclass
class Gate:
    """A set of policies that must jointly contain an Allow (e.g. one SCP layer)."""

    name: str
    policies: list[Policy]


@dataclass
class Decision:
    action: str
    resource: str | None
    outcome: Outcome
    reason: str
    blocking_gate: str | None = None
    deciding_policy: str | None = None
    resource_scope: str = "all"  # "all" or "some" when only specific ARNs are allowed
    notes: list[str] = field(default_factory=list)


@dataclass
class PrincipalContext:
    """Everything that applies to one principal's requests."""

    arn: str
    identity_policies: list[Policy] = field(default_factory=list)
    boundary: Policy | None = None
    session_policies: list[Policy] = field(default_factory=list)
    scp_layers: list[Gate] = field(default_factory=list)
    rcp_layers: list[Gate] = field(default_factory=list)

    def all_policies(self) -> list[tuple[str, Policy]]:
        out: list[tuple[str, Policy]] = [("identity", p) for p in self.identity_policies]
        if self.boundary:
            out.append(("permissions boundary", self.boundary))
        out += [("session policy", p) for p in self.session_policies]
        for layer in self.scp_layers:
            out += [(f"SCP layer '{layer.name}'", p) for p in layer.policies]
        for layer in self.rcp_layers:
            out += [(f"RCP layer '{layer.name}'", p) for p in layer.policies]
        return out


def _gate_allow(policies: list[Policy], action: str, resource: str | None):
    """Return (status, policy_source, scope) where status is allow|conditional|none."""
    best = ("none", None, "all")
    for policy in policies:
        for st in policy.iter_statements():
            if not st.is_allow or not st.matches_action(action):
                continue
            cov = st.resource_coverage(resource)
            if cov == "none":
                continue
            status = "conditional" if st.has_condition else "allow"
            rank = {"none": 0, "conditional": 1, "allow": 2}
            cand = (status, policy.source or policy.name, cov)
            if rank[status] > rank[best[0]] or (
                rank[status] == rank[best[0]] and cov == "all" and best[2] != "all"
            ):
                best = cand
    return best


def _find_denies(ctx: PrincipalContext, action: str, resource: str | None):
    definite, conditional = [], []
    for label, policy in ctx.all_policies():
        for st in policy.iter_statements():
            if st.is_allow or not st.matches_action(action):
                continue
            cov = st.resource_coverage(resource)
            if cov == "none":
                continue
            where = f"{label}: {policy.source or policy.name}"
            if st.has_condition or cov == "some":
                conditional.append((where, st))
            else:
                definite.append((where, st))
    return definite, conditional


def evaluate(ctx: PrincipalContext, action: str, resource: str | None = None) -> Decision:
    """Decide whether ``ctx`` may perform ``action`` on ``resource`` (None = any)."""
    definite, conditional_denies = _find_denies(ctx, action, resource)
    if definite:
        where, st = definite[0]
        return Decision(
            action, resource, Outcome.EXPLICIT_DENY,
            f"Explicit Deny in {where}" + (f" (Sid {st.sid})" if st.sid else ""),
            blocking_gate=where.split(":")[0], deciding_policy=where,
        )

    gates: list[tuple[str, list[Policy]]] = []
    gates += [(f"SCP layer '{g.name}'", g.policies) for g in ctx.scp_layers]
    gates += [(f"RCP layer '{g.name}'", g.policies) for g in ctx.rcp_layers]
    if ctx.boundary is not None:
        gates.append(("permissions boundary", [ctx.boundary]))
    if ctx.session_policies:
        gates.append(("session policy", ctx.session_policies))
    gates.append(("identity policies", ctx.identity_policies))

    conditional = False
    scope = "all"
    notes: list[str] = []
    identity_source = None
    for gate_name, policies in gates:
        status, source, cov = _gate_allow(policies, action, resource)
        if status == "none":
            return Decision(
                action, resource, Outcome.IMPLICIT_DENY,
                f"No Allow for {action} in {gate_name}",
                blocking_gate=gate_name,
            )
        if status == "conditional":
            conditional = True
            notes.append(f"Allow in {gate_name} depends on a Condition ({source})")
        if cov == "some":
            scope = "some"
        if gate_name == "identity policies":
            identity_source = source

    for where, _ in conditional_denies:
        conditional = True
        notes.append(f"A conditional or resource-scoped Deny may apply ({where})")

    outcome = Outcome.CONDITIONAL if conditional else Outcome.ALLOW
    return Decision(
        action, resource, outcome,
        f"Allowed by {identity_source}" + (" subject to conditions" if conditional else ""),
        deciding_policy=identity_source, resource_scope=scope, notes=notes,
    )


def statement_actions(policies: list[Policy]) -> set[str]:
    """Concrete (wildcard-free) actions named anywhere in the given policies."""
    out: set[str] = set()
    for p in policies:
        for st in p.iter_statements():
            for a in st.actions + st.not_actions:
                if "*" not in a and "?" not in a and ":" in a:
                    out.add(a)
    return out


__all__ = [
    "Decision", "Gate", "Outcome", "PrincipalContext", "Statement",
    "evaluate", "statement_actions",
]
