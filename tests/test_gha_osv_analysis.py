import json
from pathlib import Path

from ztlens.analysis import fingerprint, posture, trend
from ztlens.cli import main
from ztlens.gha import load_workflows, run_gha
from ztlens.osv import parse_dependencies

FX = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent


def test_gha_risky_workflow():
    wfs, warn = load_workflows([str(FX / "workflows" / "risky.yml")])
    assert warn == []
    ids = [f.rule.id for f in run_gha(wfs)]
    for rule in ("GHA001", "GHA002", "GHA003", "GHA004", "GHA005", "GHA006"):
        assert rule in ids
    assert ids.count("GHA002") == 2  # run: and github-script


def test_gha_safe_workflow_is_clean():
    wfs, _ = load_workflows([str(FX / "workflows" / "safe.yml")])
    assert run_gha(wfs) == []


def test_ztlens_passes_its_own_workflow_checks():
    wfs, _ = load_workflows([str(ROOT)])
    assert len(wfs) >= 3
    assert run_gha(wfs) == []


def test_requirements_parsing():
    purls = [p.purl for p in parse_dependencies(FX / "requirements.txt")]
    assert purls == ["pkg:pypi/jinja2@2.10", "pkg:pypi/pyyaml@5.3", "pkg:pypi/flask@3.0.0"]


def test_cyclonedx_and_npm_lock(tmp_path):
    c = tmp_path / "bom.json"
    c.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}]}))
    n = tmp_path / "package-lock.json"
    n.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"}, "node_modules/@babel/core": {"version": "7.0.0"},
        "node_modules/minimist": {"version": "1.2.0"}}}))
    assert [p.purl for p in parse_dependencies(c)] == ["pkg:npm/lodash@4.17.15"]
    assert [p.purl for p in parse_dependencies(n)] == ["pkg:npm/%40babel/core@7.0.0",
                                                       "pkg:npm/minimist@1.2.0"]


def test_deps_cli_offline(tmp_path):
    out = tmp_path / "d.json"
    main(["deps", str(FX / "requirements.txt"), "--osv-cache", str(FX / "osv-cache.json"),
          "--kev", str(FX / "kev-sample.json"), "--epss", str(FX / "epss-sample.json"),
          "--offline", "--fail-on", "none", "-o", str(out)])
    r = json.loads(out.read_text())
    got = {(f["rule_id"], f["principal"]) for f in r["findings"]}
    assert got == {("VUL002", "pyyaml@5.3"), ("VUL004", "jinja2@2.10"), ("VUL004", "pyyaml@5.3")}
    epss_finding = next(f for f in r["findings"] if f["rule_id"] == "VUL002")
    assert "fixed in: 5.3.1" in epss_finding["evidence"]


def _f(sev, rule="X1", who="a", msg="m"):
    return {"rule_id": rule, "principal": who, "message": msg, "severity": sev,
            "nist_800_207_tenets": [3], "source": "kubernetes"}


def test_posture_score_formula():
    r = {"principals_analyzed": 2, "findings": [_f("critical"), _f("high", who="b")]}
    p = posture(r)
    assert p["risk_points"] == 15 and p["score"] == 25.0
    assert posture({"principals_analyzed": 5, "findings": []})["score"] == 100.0


def test_trend_new_and_resolved():
    old = {"principals_analyzed": 2, "findings": [_f("high", "A"), _f("low", "B")]}
    new = {"principals_analyzed": 2, "findings": [_f("low", "B"), _f("critical", "C")]}
    t = trend([("t1", old), ("t2", new)])
    assert [x["label"] for x in t["timeline"]] == ["t1", "t2"]
    assert [f["rule_id"] for f in t["latest_changes"]["new"]] == ["C"]
    assert [f["rule_id"] for f in t["latest_changes"]["resolved"]] == ["A"]
    assert t["latest_changes"]["persisting"] == 1
    assert fingerprint(old["findings"][1]) == fingerprint(new["findings"][0])


def test_osv_groups_aliases_and_keeps_highest_severity():
    from ztlens.osv import Package, to_vulns
    adv = lambda i, sev, fix: {"id": i, "aliases": ["CVE-2024-0001"], "summary": "x",
                               "affected": [{"ranges": [{"events": [{"fixed": fix}]}]}],
                               "database_specific": {"severity": sev} if sev else {}}
    p = Package("pkg:pypi/demo@1.0", [adv("PYSEC-1", "", "1.1"), adv("GHSA-aaaa", "HIGH", "1.2"),
                                      adv("PYSEC-1", "", "1.1")])
    vulns, meta = to_vulns([p])
    assert [v.cve for v in vulns] == ["CVE-2024-0001"]
    m = meta["CVE-2024-0001|demo|1.0"]
    assert m["osv_severity"] == "HIGH" and m["fixed"] == ["1.1", "1.2"]
    assert m["osv_ids"] == ["GHSA-aaaa", "PYSEC-1"]


def test_multi_source_score_is_average_of_sources():
    r = {"principals_analyzed": 12, "subjects_by_source": {"kubernetes": 2, "dependencies": 10},
         "findings": [dict(_f("critical", who="sa"), source="kubernetes"),
                      dict(_f("high", who="pkg"), source="dependencies")]}
    p = posture(r)
    assert p["score_by_source"] == {"kubernetes": 50.0, "dependencies": 95.0}
    assert p["score"] == 72.5


def _fx(rule, sev, principal, source, evidence=()):
    return {"rule_id": rule, "severity": sev, "principal": principal, "source": source, "title": rule,
            "message": rule + principal, "evidence": list(evidence), "remediation": "fix it",
            "nist_800_207_tenets": [5]}


def test_fix_plan_puts_known_exploited_first_and_scores_cumulatively():
    from ztlens.analysis import fix_plan
    report = {"subjects_by_source": {"kubernetes": 2, "dependencies": 100},
              "findings": [_fx("K8S003", "high", "sa:a", "kubernetes"), _fx("K8S003", "high", "sa:b", "kubernetes"),
                           _fx("VUL001", "critical", "pillow@9.2.0", "vulnerability",
                              ["fixed in: 9.3.0, 10.0.0b1"]),
                           _fx("VUL004", "high", "pillow@9.2.0", "dependencies", ["fixed in: 9.4.0, abc123"])]}
    plan = fix_plan(report)
    assert plan["steps"][0]["action"] == "Upgrade pillow@9.2.0" and plan["steps"][0]["urgent"]
    assert "9.4.0" in plan["steps"][0]["how"]  # smallest stable version fixing every advisory
    assert plan["steps"][1]["action"].startswith("K8S003")
    assert plan["score_after_plan"] == 100.0
    assert plan["steps"][0]["score_after"] < plan["steps"][1]["score_after"]


def test_kev_findings_count_toward_dependency_score():
    from ztlens.analysis import posture
    report = {"subjects_by_source": {"kubernetes": 1, "dependencies": 10},
              "findings": [_fx("VUL001", "critical", "x@1", "vulnerability")]}
    assert posture(report)["score_by_source"]["dependencies"] == 90.0


def test_history_tracks_new_and_resolved(tmp_path):
    import json
    from ztlens.cli import main
    a = {"subjects_by_source": {"kubernetes": 2}, "summary": {}, "findings": [_fx("K8S003", "high", "sa:a", "kubernetes")]}
    b = {"subjects_by_source": {"kubernetes": 2}, "summary": {}, "findings": [_fx("K8S004", "medium", "sa:b", "kubernetes")]}
    (tmp_path / "a.json").write_text(json.dumps(a)); (tmp_path / "b.json").write_text(json.dumps(b))
    h = tmp_path / "h.json"
    main(["history", str(tmp_path / "a.json"), "--history", str(h), "--label", "w1"])
    main(["history", str(tmp_path / "b.json"), "--history", str(h), "--label", "w2"])
    runs = json.loads(h.read_text())["runs"]
    assert runs[0]["new"] is None and "fingerprints" not in runs[0]
    assert runs[1]["new"] == 1 and runs[1]["resolved"] == 1
