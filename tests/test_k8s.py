import json
from pathlib import Path

from ztlens.cli import main
from ztlens.k8s import load_rbac, run_k8s

FX = Path(__file__).parent / "fixtures"


def findings():
    subjects, warnings = load_rbac([FX / "k8s-rbac.yaml"])
    assert warnings == []
    return run_k8s(subjects)


def rules_for(fs, subject):
    return {f.rule.id for f in fs if f.principal == subject}


def test_k8s_expected_findings():
    fs = findings()
    assert rules_for(fs, "group:platform-ops") == {"K8S001"}
    assert rules_for(fs, "serviceaccount:operators:example-operator") == {
        "K8S002", "K8S003", "K8S007"}
    assert rules_for(fs, "serviceaccount:shop:default") == {"K8S004", "K8S006"}
    # resourceNames-scoped secret read is not reported
    assert rules_for(fs, "user:dev@example.com") == {"K8S004"}
    assert rules_for(fs, "group:system:authenticated") == {"K8S005"}
    # binding the unauthenticated group to discovery only is fine
    assert rules_for(fs, "group:system:unauthenticated") == set()


def test_cluster_wide_secret_read_is_high():
    f = next(f for f in findings() if f.rule.id == "K8S003")
    assert f.severity.value == "high"


def test_kubectl_json_list_input(tmp_path):
    lst = {"apiVersion": "v1", "kind": "List", "items": [
        {"kind": "ClusterRoleBinding", "metadata": {"name": "x"},
         "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "build"}]}]}
    p = tmp_path / "rbac.json"
    p.write_text(json.dumps(lst))
    subjects, _ = load_rbac([p])
    assert {f.rule.id for f in run_k8s(subjects)} == {"K8S001"}


def test_cli_k8s_exit_code(tmp_path):
    assert main(["k8s", str(FX / "k8s-rbac.yaml"), "-o", str(tmp_path / "o.json")]) == 1
    assert main(["k8s", str(FX / "k8s-rbac.yaml"), "--fail-on", "none",
                 "-o", str(tmp_path / "o.json")]) == 0
