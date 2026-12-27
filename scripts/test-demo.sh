#!/usr/bin/env bash
# Offline tests for deploy/demo.sh: which checklein it signs with, and that its
# Docker image is this version's. curl, docker, cargo and checklein are stubs.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# Only these tools and the stubs are on PATH, so nothing installed here is found.
mkdir "$WORK/tools"
for tool in bash dirname mktemp rm tr grep cat; do
  ln -s "$(command -v "$tool")" "$WORK/tools/$tool"
done
printf '#!/bin/sh\necho "HTTP/1.1 200 OK"\n' > "$WORK/tools/curl"
chmod +x "$WORK/tools/curl"

stub() { # <case> <command>...: each command records how it was called
  local dir="$WORK/$1" cmd
  mkdir "$dir"
  shift
  for cmd in "$@"; do
    # shellcheck disable=SC2016 # $* is for the stub to expand
    printf '#!/bin/sh\necho "%s $*" >> "$CALLS"\necho "Signature: stub"\n' "$cmd" > "$dir/$cmd"
    chmod +x "$dir/$cmd"
  done
}
signs_with() { # <case> <expected call> [CHECKLEIN]
  : > "$WORK/calls"
  env -i PATH="$WORK/$1:$WORK/tools" CALLS="$WORK/calls" CHECKLEIN="${3:-}" \
    bash deploy/demo.sh shop.test:8080 > "$WORK/out" 2>&1 || fail "$1: $(cat "$WORK/out")"
  [ "$(cat "$WORK/calls")" = "$2" ] || fail "$1: called '$(cat "$WORK/calls")', wanted '$2'"
  [ "$(grep -c '^== ' "$WORK/out")" = 4 ] || fail "$1: did not send all four cases"
  echo "ok: $1"
}

# The image is tagged major.minor, like the ones in the Compose files.
version="$(sed -n 's/^version = "\([0-9]*\.[0-9]*\)\..*/\1/p' Cargo.toml | head -1)"
[ -n "$version" ] || fail "no workspace version in Cargo.toml"
image="ghcr.io/checklein/checklein:$version"
for f in deploy/demo.sh deploy/*/compose.yml; do
  grep -qF "$image" "$f" || fail "$f does not use $image"
done
echo "ok: demo.sh and the Compose files use $image"

stub binary checklein docker cargo
signs_with binary "checklein sign-test-request shop.test:8080"

stub docker docker cargo
signs_with docker "docker run --rm --network none $image sign-test-request shop.test:8080"

stub override checklein docker mine
signs_with override "mine --flag sign-test-request shop.test:8080" "mine --flag"

stub nothing cargo
: > "$WORK/calls"
if env -i PATH="$WORK/nothing:$WORK/tools" CALLS="$WORK/calls" \
  bash deploy/demo.sh > "$WORK/out" 2>&1; then
  fail "succeeded with neither checklein nor docker"
fi
grep -q '^demo.sh: found neither' "$WORK/out" || fail "no reason given: $(cat "$WORK/out")"
[ ! -s "$WORK/calls" ] || fail "fell back to cargo"
echo "ok: refuses with neither checklein nor docker"
