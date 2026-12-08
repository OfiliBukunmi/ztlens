"""Guardrail change impact: what a proposed SCP/RCP change breaks or opens up.

Compares effective access for every principal before and after an organization
policy change. Probe actions are every concrete action named in the principals'
own policies, in either SCP set, in the requirements file, plus the escalation and
telemetry actions ztlens already tracks.
"""

from __future__ import annotations

from dataclasses import dataclass

from .evaluator import evaluate, statement_actions
from .loader import Inventory, load_inventory
from .rules import ESCALATION_PATHS, TELEMETRY_ACTIONS


@dataclass
class Change:
    principal: str
    action: str
    before: str
    after: str
    reason: str
    required: bool = False

    @property
    def kind(self) -> str:
        return "breaks" if self.after in ("implicit_deny", "explicit_deny") else "opens"

    def to_dict(self) -> dict:
        return {"principal": self.principal, "action": self.action, "before": self.before,
                "after": self.after, "kind": self.kind, "reason": self.reason,
                "breaks_declared_requirement": self.required}


def probe_actions(inv_before: Inventory, inv_after: Inventory,
                  requirements: dict | None = None) -> list[str]:
    actions: set[str] = set()
    for inv in (inv_before, inv_after):
        for p in inv.principals:
            actions |= statement_actions(p.context.identity_policies)
            for layer in p.context.scp_layers + p.context.rcp_layers:
                actions |= statement_actions(layer.policies)
    for _, path in ESCALATION_PATHS:
        actions |= set(path)
    actions |= set(TELEMETRY_ACTIONS)
    for req in (requirements or {}).get("requirements", []):
        actions |= set(req.get("actions", []))
    return sorted(actions, key=str.lower)


def org_diff(details: dict, before: dict, after: dict,
             requirements: dict | None = None) -> list[Change]:
    inv_b = load_inventory(details, before)
    inv_a = load_inventory(details, after)
    actions = probe_actions(inv_b, inv_a, requirements)
    required = set()
    for req in (requirements or {}).get("requirements", []):
        p = inv_b.by_name(req["principal"])
        if p:
            required |= {(p.arn, a.lower()) for a in req.get("actions", [])}
    changes: list[Change] = []
    for pb, pa in zip(inv_b.principals, inv_a.principals):
        for action in actions:
            db = evaluate(pb.context, action)
            da = evaluate(pa.context, action)
            if db.outcome.permits != da.outcome.permits:
                changes.append(Change(pb.arn, action, db.outcome.value, da.outcome.value,
                                      da.reason, (pb.arn, action.lower()) in required))
    return changes
