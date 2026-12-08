import json
from pathlib import Path

from ztlens.cli import main
from ztlens.diff import org_diff
from ztlens.loader import load_inventory, load_json
from ztlens.rules import run_all

FX = Path(__file__).parent / "fixtures"


def scan():
    inv = load_inventory(load_json(FX / "iam.json"), load_json(FX / "org.json"))
    return inv, run_all(inv, load_json(FX / "requirements.json"))


def ids_for(findings, name):
    return {f.rule.id for f in findings if f.principal.endswith("/" + name)}


def test_expected_findings_per_principal():
    inv, findings = scan()
    assert not inv.warnings
    assert ids_for(findings, "alice") == {"ZTL001", "ZTL006", "ZTL008"}
    assert ids_for(findings, "bob") == {"ZTL002", "ZTL003", "ZTL006"}
    assert ids_for(findings, "open-role") == {"ZTL005"}
    assert ids_for(findings, "vendor-role") == {"ZTL005"}
    assert ids_for(findings, "partner-role") == set()  # ExternalId condition present
    assert ids_for(findings, "app-role") == {"ZTL007"}  # boundary blocks escalation
    assert "ZTL004" in ids_for(findings, "ci-deployer")


def test_scp_suppresses_telemetry_actions_it_denies():
    _, findings = scan()
    tel = next(f for f in findings if f.rule.id == "ZTL008" and f.principal.endswith("alice"))
    assert "cloudtrail:StopLogging" not in tel.evidence


def test_org_diff_flags_declared_requirement():
    changes = org_diff(load_json(FX / "iam.json"), load_json(FX / "org.json"),
                       load_json(FX / "org-proposed.json"), load_json(FX / "requirements.json"))
    assert {c.action for c in changes} == {"ec2:RunInstances"}
    assert [c.principal.split("/")[-1] for c in changes if c.required] == ["ci-deployer"]


def test_cli_sarif_is_valid_shape(tmp_path):
    out = tmp_path / "r.sarif"
    code = main(["scan", "--iam", str(FX / "iam.json"), "--org", str(FX / "org.json"),
                 "--format", "sarif", "-o", str(out)])
    assert code == 1  # high findings present with default --fail-on high
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} <= rule_ids


def test_cli_fail_on_none(tmp_path):
    assert main(["scan", "--iam", str(FX / "iam.json"), "--fail-on", "none",
                 "-o", str(tmp_path / "x.json")]) == 0


def test_cli_explain(capsys):
    code = main(["explain", "--iam", str(FX / "iam.json"), "--principal", "app-role",
                 "--action", "s3:PutObject"])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["blocking_gate"] == "permissions boundary"
