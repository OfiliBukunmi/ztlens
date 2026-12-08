"""Kubernetes RBAC: effective permissions per subject and Zero Trust checks.

Input is the output of
  kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o json
or Kubernetes manifests (JSON, or YAML when PyYAML is installed), so ztlens can
scan a live cluster export or the manifests of a Helm chart before install.

Kubernetes RBAC is purely additive (there are no deny rules), so a subject's
effective permissions are the union of every rule bound to it. Behaviour follows
the public Kubernetes documentation "Using RBAC Authorization" and the RBAC Good
Practices page; checks follow the NSA/CISA Kubernetes Hardening Guidance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .rules import Finding, Rule, Severity, register

K8S_DOCS = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
NSA_CISA = "https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF"

register(
    Rule("K8S001", "Cluster-wide wildcard or cluster-admin access", Severity.HIGH, (3, 6),
         ("AC-6", "AC-6(5)"),
         "Bind cluster-admin only to break-glass groups; give workloads namespaced Roles "
         "that list exact resources and verbs.",
         "Subject can perform any verb on any resource across the cluster.",
         "kubernetes", (K8S_DOCS, NSA_CISA)),
    Rule("K8S002", "RBAC privilege escalation verb", Severity.HIGH, (3, 6),
         ("AC-6", "AC-6(10)"),
         "Remove escalate, bind and impersonate verbs and token/CSR approval rights from "
         "non-administrative subjects.",
         "Subject holds a verb that lets it grant itself more permissions.",
         "kubernetes", (K8S_DOCS,)),
    Rule("K8S003", "Can read Secrets", Severity.MEDIUM, (1, 3),
         ("AC-6", "SC-28"),
         "Limit get/list/watch on secrets to named resources (resourceNames) in the "
         "workload's own namespace; list and watch reveal every secret's contents.",
         "Subject can read Secret values.",
         "kubernetes", (K8S_DOCS,)),
    Rule("K8S004", "Can execute into or create workloads", Severity.MEDIUM, (3, 6),
         ("AC-6", "CM-7"),
         "Restrict pods/exec, pods/attach and workload creation to deployment pipelines; "
         "enforce Pod Security Admission 'restricted' so created pods cannot escalate.",
         "Subject can run code in the cluster, which can expose any mounted service account.",
         "kubernetes", (K8S_DOCS, NSA_CISA)),
    Rule("K8S005", "Anonymous or all-authenticated access", Severity.CRITICAL, (6,),
         ("AC-3", "IA-2", "AC-14"),
         "Remove bindings to system:anonymous, system:unauthenticated and "
         "system:authenticated except the built-in discovery roles.",
         "Unauthenticated users, or every authenticated identity, receive permissions.",
         "kubernetes", (NSA_CISA,)),
    Rule("K8S006", "Default service account has permissions", Severity.MEDIUM, (3,),
         ("AC-6", "IA-9"),
         "Create a dedicated service account per workload and set "
         "automountServiceAccountToken: false on the default account.",
         "Every pod that does not name a service account inherits these permissions.",
         "kubernetes", (NSA_CISA,)),
    Rule("K8S007", "Node proxy or kubelet access", Severity.HIGH, (6,),
         ("AC-6", "AC-3"),
         "Remove access to nodes/proxy; it bypasses audit logging and admission control "
         "when talking to the kubelet.",
         "Subject can reach the kubelet API through nodes/proxy.",
         "kubernetes", (K8S_DOCS,)),
)

DISCOVERY_ROLES = {"system:discovery", "system:basic-user", "system:public-info-viewer"}
ANON_GROUPS = {"system:anonymous", "system:unauthenticated", "system:authenticated"}
WORKLOAD_RESOURCES = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets",
                      "jobs", "cronjobs", "replicationcontrollers"}


@dataclass(frozen=True)
class Grant:
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]
    resource_names: tuple[str, ...]
    namespace: str | None  # None = cluster-wide
    via: str  # "ClusterRoleBinding/x -> ClusterRole/y"

    def allows(self, verb: str, resource: str, group: str | None = None) -> bool:
        def hit(values, v):
            return "*" in values or v in values
        res_ok = hit(self.resources, resource) or (
            "/" in resource and f"*/{resource.split('/', 1)[1]}" in self.resources)
        grp_ok = group is None or hit(self.api_groups, group)
        return hit(self.verbs, verb) and res_ok and grp_ok


@dataclass
class Subject:
    kind: str
    name: str
    namespace: str | None
    grants: list[Grant] = field(default_factory=list)

    @property
    def id(self) -> str:
        if self.kind == "ServiceAccount":
            return f"serviceaccount:{self.namespace}:{self.name}"
        return f"{self.kind.lower()}:{self.name}"

    @property
    def is_system(self) -> bool:
        return self.name.startswith("system:") or (self.namespace or "").startswith("kube-")

    def can(self, verb: str, resource: str, *, cluster_wide: bool = False,
            unrestricted: bool = True) -> list[Grant]:
        out = []
        for g in self.grants:
            if cluster_wide and g.namespace is not None:
                continue
            if unrestricted and g.resource_names:
                continue
            if g.allows(verb, resource):
                out.append(g)
        return out


def _load_docs(path: str | Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
        docs = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        try:
            import yaml  # optional dependency
        except ImportError as exc:  # pragma: no cover
            raise SystemExit("YAML input needs PyYAML: pip install ztlens[yaml]") from exc
        try:
            docs = [d for d in yaml.safe_load_all(text) if d]
        except yaml.YAMLError as exc:
            raise ValueError(f"not valid YAML (templated or malformed): {exc.__class__.__name__}") from exc
    out: list[dict] = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "List" or "items" in d:
            out.extend(d.get("items", []))
        else:
            out.append(d)
    return out


def load_rbac(paths: Iterable[str | Path]) -> tuple[dict[str, Subject], list[str]]:
    docs: list[dict] = []
    warnings: list[str] = []
    for p in paths:
        try:
            docs.extend(_load_docs(p))
        except ValueError as exc:
            warnings.append(f"{p}: skipped, {exc}")
    roles: dict[tuple[str, str | None, str], list[dict]] = {}
    for d in docs:
        kind = d.get("kind")
        if kind in ("Role", "ClusterRole"):
            meta = d.get("metadata", {})
            ns = meta.get("namespace") if kind == "Role" else None
            roles[(kind, ns, meta.get("name", ""))] = d.get("rules") or []

    subjects: dict[str, Subject] = {}
    for d in docs:
        kind = d.get("kind")
        if kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        meta = d.get("metadata", {})
        bns = meta.get("namespace") if kind == "RoleBinding" else None
        ref = d.get("roleRef", {})
        rkind, rname = ref.get("kind"), ref.get("name", "")
        rules = roles.get((rkind, bns if rkind == "Role" else None, rname))
        if rules is None:
            if rname == "cluster-admin" and rkind == "ClusterRole":
                rules = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
            else:
                warnings.append(f"{kind}/{meta.get('name')} references missing {rkind}/{rname}")
                continue
        via = f"{kind}/{meta.get('name')} -> {rkind}/{rname}"
        for s in d.get("subjects") or []:
            sns = s.get("namespace") or (bns if s.get("kind") == "ServiceAccount" else None)
            subj = Subject(s.get("kind", ""), s.get("name", ""), sns)
            subj = subjects.setdefault(subj.id, subj)
            for r in rules:
                if r.get("nonResourceURLs"):
                    continue
                subj.grants.append(Grant(
                    tuple(r.get("apiGroups") or [""]), tuple(r.get("resources") or []),
                    tuple(r.get("verbs") or []), tuple(r.get("resourceNames") or []),
                    bns, via))
    return subjects, warnings


def _f(rule: str, s: Subject, msg: str, grants: list[Grant], sev: Severity | None = None,
       extra: list[str] | None = None) -> Finding:
    from .rules import RULES
    ev = sorted({g.via + (f" (namespace {g.namespace})" if g.namespace else " (cluster-wide)")
                 for g in grants})
    return Finding(RULES[rule], s.id, msg, sev or RULES[rule].severity, (extra or []) + ev)


def check_subject(s: Subject, include_system: bool = False) -> list[Finding]:
    if not include_system:
        if s.name.startswith("system:") and s.name not in ANON_GROUPS:
            return []
        # Built-in roles (system:*) are maintained by Kubernetes itself; a custom
        # subject in kube-system bound to cluster-admin is still reported.
        builtin = [g for g in s.grants if g.via.rsplit("/", 1)[-1].startswith("system:")]
        if builtin and s.name not in ANON_GROUPS:
            s = Subject(s.kind, s.name, s.namespace, [g for g in s.grants if g not in builtin])
    out: list[Finding] = []
    name = s.id

    admin = [g for g in s.grants if "*" in g.verbs and "*" in g.resources and "*" in g.api_groups]
    cluster_admin = [g for g in admin if g.namespace is None]
    if cluster_admin:
        out.append(_f("K8S001", s, f"{name} has every verb on every resource cluster-wide",
                      cluster_admin))
    elif admin:
        out.append(_f("K8S001", s, f"{name} has every verb on every resource in "
                      f"{len({g.namespace for g in admin})} namespace(s)", admin, Severity.MEDIUM))

    if not cluster_admin:
        esc = []
        for verb, res, label in [
            ("escalate", "clusterroles", "escalate on ClusterRoles"),
            ("escalate", "roles", "escalate on Roles"),
            ("bind", "clusterroles", "bind ClusterRoles"),
            ("bind", "roles", "bind Roles"),
            ("impersonate", "users", "impersonate users"),
            ("impersonate", "groups", "impersonate groups"),
            ("impersonate", "serviceaccounts", "impersonate service accounts"),
            ("create", "serviceaccounts/token", "mint service account tokens"),
            ("update", "certificatesigningrequests/approval", "approve certificate requests"),
            ("patch", "mutatingwebhookconfigurations", "change mutating webhooks"),
            ("create", "clusterrolebindings", "create ClusterRoleBindings"),
        ]:
            g = s.can(verb, res, unrestricted=False)
            if g:
                esc.append((label, g))
        for label, g in esc:
            out.append(_f("K8S002", s, f"{name} can {label}", g))

        secrets = [g for v in ("get", "list", "watch") for g in s.can(v, "secrets")]
        if secrets:
            wide = any(g.namespace is None for g in secrets)
            out.append(_f("K8S003", s, f"{name} can read Secrets "
                          + ("in every namespace" if wide else "in its namespace"),
                          secrets, Severity.HIGH if wide else Severity.MEDIUM))

        run = []
        for res in ("pods/exec", "pods/attach", "pods/ephemeralcontainers"):
            run += s.can("create", res) + s.can("update", res) + s.can("patch", res)
        for res in WORKLOAD_RESOURCES:
            run += s.can("create", res)
        if run:
            out.append(_f("K8S004", s, f"{name} can exec into or create workloads", run))

        proxy = s.can("get", "nodes/proxy") + s.can("create", "nodes/proxy")
        if proxy:
            out.append(_f("K8S007", s, f"{name} can use nodes/proxy", proxy))

    if s.kind == "Group" and s.name in ANON_GROUPS:
        real = [g for g in s.grants if g.via.split("/")[-1] not in DISCOVERY_ROLES]
        if real:
            sev = Severity.HIGH if s.name == "system:authenticated" else Severity.CRITICAL
            out.append(_f("K8S005", s, f"{s.name} is granted non-discovery permissions",
                          real, sev))
    if s.kind == "User" and s.name == "system:anonymous" and s.grants:
        out.append(_f("K8S005", s, "system:anonymous is granted permissions", s.grants))

    if s.kind == "ServiceAccount" and s.name == "default" and s.grants:
        out.append(_f("K8S006", s, f"default service account in namespace {s.namespace} "
                      "has RBAC permissions", s.grants))
    return out


def run_k8s(subjects: dict[str, Subject], include_system: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for s in subjects.values():
        findings.extend(check_subject(s, include_system))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule.id, f.principal))
    return findings
