#!/usr/bin/env bash
# Checks the Helm chart without a cluster: lint, render every example, and make sure
# the guard rails refuse unsafe values. Also packages it as a release does. Needs helm.
set -euo pipefail
cd "$(dirname "$0")/.."
CHART=deploy/helm/checklein
render() { helm template t "$CHART" "$@" >/dev/null; }
fails=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails + 1)); }
# check NAME CMD...: PASS if CMD succeeds.
check() {
  local name="$1"
  shift
  if "$@"; then ok "$name"; else bad "$name"; fi
}
has() { grep -q -- "$1" <<<"$out"; }

check "helm lint --strict" helm lint --strict "$CHART" --quiet

for v in deploy/kubernetes/*/values.yaml; do
  check "renders with $v" render -f "$v"
done

trust="--set-json=trustLists={\"trust-list.json\":$(cat examples/trust-list.json)}"
out=$(helm template t "$CHART" "$trust" --set 'denyOn={challenge}' --set fetch=true)
for want in '--trust-list=/etc/checklein/trust-lists/trust-list.json' '--deny-on=challenge' \
  '--forwarded=x-forwarded' 'readOnlyRootFilesystem: true' \
  'automountServiceAccountToken: false' 'kind: NetworkPolicy'; do
  check "renders $want" has "$want"
done

out=$(helm template t "$CHART" --set receipts.enabled=true --set receipts.keySecret=ck-receipts \
  --set receipts.existingClaim=ck-log --set receipts.checkpoints.enabled=true \
  --set receipts.checkpoints.existingClaim=ck-cp)
check "renders receipts with checkpoints" has '--checkpoints='
check "receipts use the Recreate strategy" has 'type: Recreate'

refuse() {
  local what="$1"
  shift
  if render "$@" 2>/dev/null; then bad "refuses $what"; else ok "refuses $what"; fi
}
refuse "an unknown forwarded mode" --set forwarded=auto
refuse "receipts with two replicas" --set receipts.enabled=true --set receipts.keySecret=k --set replicaCount=2
refuse "receipts without a signing key" --set receipts.enabled=true
refuse "checkpoints without their own claim" --set receipts.enabled=true --set receipts.keySecret=k --set receipts.checkpoints.enabled=true
refuse "an existing trust-list ConfigMap without file names" --set existingTrustListConfigMap=lists
refuse "a NetworkPolicy that allows nobody" --set-json 'networkPolicy.from=[]'

# The release packages the chart under the version of the tag, which is the version
# in Cargo.toml: a release pull request that forgets the chart fails here.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)
check "packages as $version, the version in Cargo.toml" scripts/package-helm-chart.sh "$version" "$tmp"
out=$(helm template t "$tmp/checklein-$version.tgz" || true)
check "the package installs the image of its own release" has "image: \"ghcr.io/checklein/checklein:$version\""

# refuse_package WHAT VERSION: it must fail and write nothing.
refuse_package() {
  mkdir "$tmp/refused"
  if scripts/package-helm-chart.sh "$2" "$tmp/refused" >/dev/null 2>&1 || [ -n "$(ls -A "$tmp/refused")" ]; then
    bad "refuses to package $1"
  else
    ok "refuses to package $1"
  fi
  rmdir "$tmp/refused" 2>/dev/null || true
}
refuse_package "a version the chart doesn't have" 999.0.0
refuse_package "a tag name instead of a version" "v$version"

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "all chart checks passed"
