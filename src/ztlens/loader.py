"""Load principals and organization policies from exported JSON.

Inputs are files the user exports themselves, so ztlens never needs cloud credentials:

* ``aws iam get-account-authorization-details --output json`` (identity data)
* an organization policy file in the ztlens format (see docs/input-formats.md)::

    {
      "scp_layers": [{"name": "root", "policies": [{"name": "...", "document": {...}}]}],
      "rcp_layers": [...]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .evaluator import Gate, PrincipalContext
from .policy import Policy


@dataclass
class Principal:
    kind: str  # "user" | "role"
    name: str
    arn: str
    context: PrincipalContext
    trust_policy: Policy | None = None
    inline_policy_names: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)


@dataclass
class Inventory:
    principals: list[Principal]
    warnings: list[str] = field(default_factory=list)

    def by_arn(self, arn: str) -> Principal | None:
        return next((p for p in self.principals if p.arn == arn), None)

    def by_name(self, name: str) -> Principal | None:
        return next((p for p in self.principals if p.name == name or p.arn == name), None)


def load_json(path: str | Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_org_policies(data: dict | None) -> tuple[list[Gate], list[Gate]]:
    if not data:
        return [], []

    def layers(key: str) -> list[Gate]:
        out = []
        for layer in data.get(key, []):
            pols = [
                Policy.from_document(p["document"], name=p.get("name", ""),
                                     source=f"{key[:3]}:{layer['name']}:{p.get('name', '')}")
                for p in layer.get("policies", [])
            ]
            out.append(Gate(layer["name"], pols))
        return out

    return layers("scp_layers"), layers("rcp_layers")


def _managed_index(details: dict) -> dict[str, Policy]:
    index: dict[str, Policy] = {}
    for mp in details.get("Policies", []):
        versions = mp.get("PolicyVersionList", [])
        default = next(
            (v for v in versions if v.get("IsDefaultVersion")),
            versions[0] if versions else None,
        )
        if default is None:
            continue
        index[mp["Arn"]] = Policy.from_document(
            default["Document"], name=mp.get("PolicyName", ""), source=f"managed:{mp['Arn']}"
        )
    return index


def load_inventory(details: dict, org: dict | None = None) -> Inventory:
    scp_layers, rcp_layers = load_org_policies(org)
    managed = _managed_index(details)
    warnings: list[str] = []

    def resolve(attached: list[dict], owner: str) -> list[Policy]:
        out = []
        for a in attached:
            pol = managed.get(a["PolicyArn"])
            if pol is None:
                warnings.append(
                    f"{owner}: managed policy {a['PolicyArn']} not present in export; "
                    "re-export with --filter LocalManagedPolicy AWSManagedPolicy"
                )
            else:
                out.append(pol)
        return out

    def inline(items: list[dict], owner: str) -> list[Policy]:
        return [
            Policy.from_document(i["PolicyDocument"], name=i["PolicyName"],
                                 source=f"inline:{owner}/{i['PolicyName']}")
            for i in items
        ]

    def boundary(entity: dict, owner: str) -> Policy | None:
        pb = entity.get("PermissionsBoundary")
        if not pb:
            return None
        arn = pb.get("PermissionsBoundaryArn")
        pol = managed.get(arn)
        if pol is None:
            warnings.append(f"{owner}: permissions boundary {arn} not present in export")
            # Unknown boundary: be conservative and model it as allowing nothing.
            return Policy(name="unresolved-boundary", statements=[], source=f"boundary:{arn}")
        return pol

    groups: dict[str, list[Policy]] = {}
    for g in details.get("GroupDetailList", []):
        owner = f"group/{g['GroupName']}"
        groups[g["GroupName"]] = inline(g.get("GroupPolicyList", []), owner) + resolve(
            g.get("AttachedManagedPolicies", []), owner
        )

    principals: list[Principal] = []
    for u in details.get("UserDetailList", []):
        owner = f"user/{u['UserName']}"
        pols = inline(u.get("UserPolicyList", []), owner)
        pols += resolve(u.get("AttachedManagedPolicies", []), owner)
        for gname in u.get("GroupList", []):
            pols += groups.get(gname, [])
        ctx = PrincipalContext(u["Arn"], pols, boundary(u, owner), [], scp_layers, rcp_layers)
        principals.append(Principal(
            "user", u["UserName"], u["Arn"], ctx,
            inline_policy_names=[i["PolicyName"] for i in u.get("UserPolicyList", [])],
            groups=list(u.get("GroupList", [])),
        ))

    for r in details.get("RoleDetailList", []):
        owner = f"role/{r['RoleName']}"
        pols = inline(r.get("RolePolicyList", []), owner)
        pols += resolve(r.get("AttachedManagedPolicies", []), owner)
        ctx = PrincipalContext(r["Arn"], pols, boundary(r, owner), [], scp_layers, rcp_layers)
        trust = None
        if r.get("AssumeRolePolicyDocument"):
            trust = Policy.from_document(r["AssumeRolePolicyDocument"], name="trust",
                                         source=f"trust:{owner}")
        principals.append(Principal("role", r["RoleName"], r["Arn"], ctx, trust_policy=trust))

    return Inventory(principals, warnings)
