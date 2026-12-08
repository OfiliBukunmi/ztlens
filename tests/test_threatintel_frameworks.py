import json
from pathlib import Path

from ztlens.cli import main
from ztlens.frameworks import CSF, CSF_FUNCTIONS
from ztlens.gha import load_workflows, run_gha
from ztlens.rules import RULES
from ztlens.threatintel import actions_from_kev, kev_context
from ztlens import gha, k8s, osv, vuln  # noqa: F401  register all rules

FX = Path(__file__).parent / "fixtures"


def test_compromised_actions_flagged():
    wfs, _ = load_workflows([str(FX / "workflows" / "risky.yml")])
    hits = {f.message.split(" ")[0]: f for f in run_gha(wfs) if f.rule.id == "GHA007"}
    assert set(hits) == {"tj-actions/changed-files", "aquasecurity/trivy-action"}
    assert hits["tj-actions/changed-files"].severity.value == "critical"
    assert "CVE-2025-30066" in hits["tj-actions/changed-files"].message


def test_actions_from_kev_entry():
    kev = {"CVE-2025-30066": {"product": "changed-files GitHub Action",
                              "vulnerabilityName": "tj-actions/changed-files GitHub Action Embedded Malicious Code Vulnerability",
                              "dateAdded": "2025-03-18"}}
    assert "tj-actions/changed-files" in actions_from_kev(kev)


def test_kev_context_directive_and_due_date():
    entry = {"notes": "CISA Mitigation Instructions: https://www.cisa.gov/news-events/directives/ed-25-03-identify",
             "dueDate": "2025-09-26", "vulnerabilityName": "Cisco ASA Missing Authorization"}
    lines = kev_context(entry, "2026-12-08")
    assert "CISA Emergency Directive ED 25-03 applies" in lines
    assert any("past the federal remediation due date" in l for l in lines)


def test_every_rule_has_valid_csf_mapping():
    for rid in RULES:
        assert CSF.get(rid), f"{rid} has no CSF 2.0 mapping"
        for sub in CSF[rid]:
            assert sub[:2] in CSF_FUNCTIONS


def test_json_report_carries_framework_fields(tmp_path):
    out = tmp_path / "g.json"
    main(["gha", str(FX / "workflows"), "--fail-on", "none", "-o", str(out)])
    r = json.loads(out.read_text())
    f = next(x for x in r["findings"] if x["rule_id"] == "GHA007")
    assert f["nist_csf_2"] and "incident_response" in f
    assert r["summary"]["by_nist_csf_function"]["Respond"] >= 1


def test_every_rule_has_plain_language_explanation():
    from ztlens.explain import EXPLAIN
    for rid in RULES:
        e = EXPLAIN.get(rid)
        assert e and e["plain"] and e["impact"] and e["steps"], rid
