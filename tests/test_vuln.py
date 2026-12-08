import json
from pathlib import Path

from ztlens.cli import main
from ztlens.vuln import enrich, load_epss_file, load_kev, parse_scan, prioritize

FX = Path(__file__).parent / "fixtures"


def run(path):
    v = parse_scan(path)
    enrich(v, load_kev(str(FX / "kev-sample.json")), load_epss_file(str(FX / "epss-sample.json")))
    return {f.rule.id + ":" + f.evidence[0].split(": ")[1] for f in prioritize(v)}


def test_trivy_prioritization():
    got = run(FX / "trivy-sample.json")
    assert got == {"VUL001:CVE-2021-44228", "VUL001:CVE-2022-22965",
                   "VUL002:CVE-2022-42889", "VUL003:CVE-2022-1471"}


def test_non_cve_ids_are_ignored():
    assert all(v.cve.startswith("CVE-") for v in parse_scan(FX / "trivy-sample.json"))


def test_plain_cve_list(tmp_path):
    p = tmp_path / "cves.txt"
    p.write_text("cve-2021-44228\nCVE-2020-8203 lodash\nCVE-2021-44228\n")
    assert [v.cve for v in parse_scan(p)] == ["CVE-2021-44228", "CVE-2020-8203"]


def test_grype_and_cyclonedx(tmp_path):
    g = tmp_path / "g.json"
    g.write_text(json.dumps({"matches": [{"vulnerability": {"id": "CVE-2023-44487", "severity": "High",
                 "cvss": [{"metrics": {"baseScore": 7.5}}]}, "artifact": {"name": "golang.org/x/net", "version": "0.7.0"}}]}))
    c = tmp_path / "c.json"
    c.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"bom-ref": "p1", "name": "snakeyaml", "version": "1.30"}],
                 "vulnerabilities": [{"id": "CVE-2022-1471", "ratings": [{"score": 9.8}], "affects": [{"ref": "p1"}]}]}))
    assert run(g) == {"VUL001:CVE-2023-44487"}
    assert run(c) == {"VUL003:CVE-2022-1471"}


def test_cli_offline_and_merge(tmp_path):
    out = tmp_path / "v.json"
    code = main(["vulns", str(FX / "trivy-sample.json"), "--kev", str(FX / "kev-sample.json"),
                 "--epss", str(FX / "epss-sample.json"), "--offline", "-o", str(out)])
    assert code == 1
    k = tmp_path / "k.json"
    main(["k8s", str(FX / "k8s-rbac.yaml"), "--fail-on", "none", "-o", str(k)])
    merged = tmp_path / "m.json"
    main(["merge", str(out), str(k), "-o", str(merged)])
    m = json.loads(merged.read_text())
    assert m["sources"] == ["kubernetes", "vulnerability"]
    assert m["summary"]["total"] == len(m["findings"])
