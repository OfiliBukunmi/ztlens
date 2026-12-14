#!/usr/bin/env bash
# Builds docs/dashboard/demo-report.json, the dashboard's sample scan, from REAL public
# inputs only: widely used open-source projects pinned to exact commits or chart versions,
# plus live public vulnerability feeds (OSV.dev, CISA KEV, FIRST EPSS). No synthetic data.
# Requires: git, helm 3, network access, ztlens installed.
set -euo pipefail
WORK=$(mktemp -d)
OUT=docs/dashboard/demo-report.json
R="$WORK/reports"; mkdir -p "$R" "$WORK/charts"

# --- Source projects: tagged mid-2023 releases (workflows and lockfiles as shipped then)
PROJECTS=(
  "netbox-community/netbox v3.5.0 eac7d01977d7c23768f651904bbab50d271d10d9"
  "getsentry/sentry 23.6.0 d9d20137f236ba746fd31ce6bf0bd59790e31133"
  "jitsi/jitsi-meet stable/jitsi-meet_8719 66a9c4df2553ab5296a4fa67cb45506a650917e4"
  "argoproj/argo-cd v2.7.0 c592219140e5f48b6849f3f9a8f7aed6047d54fa"
  "prometheus/prometheus v2.45.0 8ef767e396bf8445f009f945b0162fd71827f445"
  "grafana/grafana v10.0.0 81d85ce8028dc54188e1f4482837d28f5fc7c797"
  "helm/helm v3.12.0 c9f554d75773799f72ceef38c51210f1842a1dea"
  "apache/airflow 2.6.0 ab54c63940a99646df974d4bcf2e37415e277e69"
  "home-assistant/core 2023.6.0 a4e236d0b9ca91c962173c081e29ea6523126145"
  "django/django 4.2 879e5d587b84e6fc961829611999431778eb9f6a"
)
DIRS=()
for p in "${PROJECTS[@]}"; do
  read -r repo tag sha <<<"$p"; d="$WORK/src/$(basename "$repo")"; DIRS+=("$(basename "$repo")")
  git init -q "$d" && git -C "$d" fetch -q --depth 1 "https://github.com/$repo" "$sha" && git -C "$d" checkout -q FETCH_HEAD
done
(cd "$WORK/src" && ztlens gha "${DIRS[@]}" --fail-on none -o "$R/gha.json")
(cd "$WORK/src" && ztlens deps netbox/requirements.txt sentry/requirements-frozen.txt jitsi-meet/package-lock.json --fail-on none -o "$R/deps.json")

# --- Kubernetes RBAC: 20 most-starred Helm charts on Artifact Hub that ship RBAC, default values
CHARTS=(
  "prometheus-community/kube-prometheus-stack 94.6.0" "cert-manager/cert-manager 1.21.3"
  "argo/argo-cd 10.20.6" "ingress-nginx/ingress-nginx 4.15.1" "prometheus-community/prometheus 31.0.2"
  "traefik/traefik 43.1.0" "metrics-server/metrics-server 3.14.0" "hashicorp/vault 0.35.0"
  "jenkinsci/jenkins 5.14.22" "external-secrets-operator/external-secrets 2.15.0"
  "apache-airflow/airflow 1.22.0" "vmware-tanzu/velero 12.2.5" "cluster-autoscaler/cluster-autoscaler 9.61.0"
  "metallb/metallb 0.16.2" "kyverno/kyverno 3.10.0" "cloudnative-pg/cloudnative-pg 0.29.2"
  "rancher-stable/rancher 2.16.0" "argo/argo-workflows 2.0.21" "fluent/fluent-bit 0.59.0" "datadog/datadog 3.281.0"
)
RENDERED=()
for c in "${CHARTS[@]}"; do
  read -r ref ver <<<"$c"; name=${ref#*/}
  url=$(curl -fsS "https://artifacthub.io/api/v1/packages/helm/$ref/$ver" | python3 -c 'import json,sys;print(json.load(sys.stdin)["repository"]["url"])') || { echo "skip $ref (lookup)"; continue; }
  if helm template "$name" "$name" --repo "$url" --version "$ver" > "$WORK/charts/$name.yaml" 2>/dev/null; then
    RENDERED+=("$WORK/charts/$name.yaml"); echo "rendered $ref $ver"
  else echo "skip $ref (render)"; fi
  sleep 1
done
ztlens k8s "${RENDERED[@]}" --fail-on none -o "$R/k8s.json"

ztlens merge "$R/k8s.json" "$R/gha.json" "$R/deps.json" -o "$OUT"
python3 - "$OUT" "${#RENDERED[@]}" <<'PY'
import datetime, json, sys
p, n = sys.argv[1], sys.argv[2]; d = json.load(open(p))
d["demo_sources"] = {
  "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
  "summary": "Real public inputs only, pinned so anyone can reproduce the result; refreshed weekly. "
             "Findings flag configurations worth reviewing, not confirmed exploitable flaws, and older releases "
             "have often been fixed upstream since.",
  "inputs": [
    {"source": "kubernetes", "project": f"{n} of the most-starred Helm charts on Artifact Hub that ship RBAC (kube-prometheus-stack, cert-manager, Argo CD, ingress-nginx, Vault, Jenkins, Kyverno, Rancher and others)", "commit": "", "note": "rendered with default values at pinned chart versions"},
    {"source": "github-actions", "project": "CI workflows of 10 widely used projects: NetBox, Sentry, Jitsi Meet, Argo CD, Prometheus, Grafana, Helm, Apache Airflow, Home Assistant, Django", "commit": "", "note": "tagged mid-2023 releases, pinned to commit"},
    {"source": "dependencies", "project": "NetBox v3.5.0 (requirements.txt), Sentry 23.6.0 (requirements-frozen.txt), Jitsi Meet stable 8719 (package-lock.json)", "commit": "", "note": "advisories from live OSV.dev, CISA KEV and FIRST EPSS"}]}
json.dump(d, open(p, "w"), indent=2)
print(json.dumps(d["summary"], indent=2))
PY
ztlens history "$OUT" --history docs/dashboard/history.json --label "$(date -u +%Y-%m-%d)"
