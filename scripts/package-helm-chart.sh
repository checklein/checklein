#!/usr/bin/env bash
# Package the Helm chart for a release and print the path of the package.
#
#   scripts/package-helm-chart.sh 0.4.0 dist    # dist/checklein-0.4.0.tgz
#
# The chart's `version` and `appVersion` must both be the release's version:
# `appVersion` picks the default image, so a forgotten bump would publish a chart
# that installs an older Checklein. Needs helm. Tests: scripts/test-helm-chart.sh
set -euo pipefail

fail() { echo "package-helm-chart: $*" >&2; exit 1; }

[ $# -eq 2 ] || fail "usage: $0 <version> <output directory>"
version="$1"
out="$2"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || fail "not a release version: $version"
chart="$(dirname "$0")/../deploy/helm/checklein"

for field in version appVersion; do
  got=$(sed -n "s/^$field: *\"\{0,1\}\([^\"]*\)\"\{0,1\} *\$/\1/p" "$chart/Chart.yaml")
  [ "$got" = "$version" ] || fail "Chart.yaml has $field '$got', the release is $version"
done

helm package "$chart" --destination "$out" >&2
[ -f "$out/checklein-$version.tgz" ] || fail "helm wrote no checklein-$version.tgz"
echo "$out/checklein-$version.tgz"
