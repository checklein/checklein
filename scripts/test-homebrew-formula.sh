#!/usr/bin/env bash
# Offline tests for scripts/homebrew-formula.sh. Needs bash and ruby (syntax check only).
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TARGETS="aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl"

fail() { echo "FAIL: $*" >&2; exit 1; }
# A made-up checksum, different for each target.
sum_of() { printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1; }
fixtures() {
  rm -rf "$WORK/dist" && mkdir "$WORK/dist"
  for t in $TARGETS; do
    echo "$(sum_of "$t")  checklein-v1.2.3-$t.tar.gz" > "$WORK/dist/checklein-v1.2.3-$t.tar.gz.sha256"
  done
}
refuses() { # <what> <version>
  if scripts/homebrew-formula.sh "$2" "$WORK/dist" > "$WORK/out" 2> "$WORK/err"; then fail "accepted $1"; fi
  [ ! -s "$WORK/out" ] || fail "printed a formula for $1"
  grep -q '^homebrew-formula: ' "$WORK/err" || fail "no reason given for $1"
  echo "ok: refuses $1"
}

fixtures
scripts/homebrew-formula.sh 1.2.3 "$WORK/dist" > "$WORK/checklein.rb"
ruby -c "$WORK/checklein.rb" > /dev/null
for t in $TARGETS; do
  # Each URL must be followed by the checksum of that same file.
  url="https://github.com/checklein/checklein/releases/download/v1.2.3/checklein-v1.2.3-$t.tar.gz"
  grep -A1 -F "url \"$url\"" "$WORK/checklein.rb" | grep -qF "sha256 \"$(sum_of "$t")\"" || fail "wrong URL or checksum for $t"
done
echo "ok: every target has its URL and checksum"

bad="$WORK/dist/checklein-v1.2.3-x86_64-apple-darwin.tar.gz.sha256"
rm "$bad"
refuses "a missing target" 1.2.3
: > "$bad"
refuses "an empty checksum file" 1.2.3
echo "not-a-checksum  checklein-v1.2.3-x86_64-apple-darwin.tar.gz" > "$bad"
refuses "a malformed checksum" 1.2.3
cp "$WORK/dist/checklein-v1.2.3-aarch64-apple-darwin.tar.gz.sha256" "$bad"
refuses "the checksum of another file" 1.2.3
fixtures
refuses "a version with no binaries" 9.9.9
refuses "a tag instead of a version" v1.2.3
# The Ruby interpolation must stay literal: it is the input under test.
# shellcheck disable=SC2016
refuses "Ruby code in the version" '1.2.3#{exit}'
