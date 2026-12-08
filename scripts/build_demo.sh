#!/usr/bin/env bash
# Builds docs/dashboard/demo-report.json from REAL public inputs plus live public feeds.
# Inputs are intentionally vulnerable open-source training projects, pinned to commits.
set -euo pipefail
WORK=$(mktemp -d)
OUT=docs/dashboard/demo-report.json
clone() { git -C "$WORK" init -q "$2" && git -C "$WORK/$2" fetch -q --depth 1 "https://github.com/$1" "$3" && git -C "$WORK/$2" checkout -q FETCH_HEAD; }
clone step-security/github-actions-goat github-actions-goat 4da23c8602b4589bacdf7de77240113e02cdb884
clone madhuakula/kubernetes-goat       kubernetes-goat     723a0db478f050d173d23b4ce5044b65bce0bdd0
clone adeyosemanputra/pygoat            pygoat              2aa4cc14f251e4a780e94e200aed6b36a5b15c21
clone juice-shop/juice-shop             juice-shop          9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f
R="$WORK/reports"; mkdir -p "$R"
(cd "$WORK" && ztlens gha github-actions-goat --fail-on none -o "$R/gha.json")
(cd "$WORK" && find kubernetes-goat/scenarios -name '*.yaml' -print0 | xargs -0 ztlens k8s --fail-on none -o "$R/k8s.json")
(cd "$WORK" && ztlens deps pygoat/requirements.txt juice-shop/package-lock.json --fail-on none -o "$R/deps.json")
F=tests/fixtures
ztlens aws --iam $F/iam.json --org $F/org.json --requirements $F/requirements.json --fail-on none -o "$R/aws.json"
ztlens merge "$R/k8s.json" "$R/gha.json" "$R/deps.json" "$R/aws.json" -o "$OUT"
python3 - "$OUT" <<'PY'
import datetime, json, sys
p = sys.argv[1]; d = json.load(open(p))
d["demo_sources"] = {
  "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
  "inputs": [
    {"source": "github-actions", "project": "step-security/github-actions-goat", "commit": "4da23c8", "note": "intentionally vulnerable GitHub Actions training project"},
    {"source": "kubernetes", "project": "madhuakula/kubernetes-goat", "commit": "723a0db", "note": "intentionally vulnerable Kubernetes training project (scenarios/)"},
    {"source": "dependencies", "project": "adeyosemanputra/pygoat (requirements.txt) and juice-shop/juice-shop (package-lock.json)", "commit": "2aa4cc1 / 9fdb1f8", "note": "OWASP intentionally vulnerable applications; advisories from live OSV.dev, CISA KEV and FIRST EPSS"},
    {"source": "aws", "project": "synthetic sample account", "commit": "", "note": "made-up data; no real AWS account"}]}
json.dump(d, open(p, "w"), indent=2)
print(json.dumps(d["summary"], indent=2))
PY
