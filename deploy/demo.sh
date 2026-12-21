#!/usr/bin/env bash
# Sends four requests through a running demo stack and shows what the app received.
#
#   docker compose -f deploy/nginx/compose.yml up -d   # or traefik / caddy
#   deploy/demo.sh                                              # default: localhost:8080
#
# The signed request comes from `checklein sign-test-request`, which uses the
# published RFC 9421 test key that examples/trust-list.json trusts. Demo only:
# that private key is public. The checklein binary is taken from $CHECKLEIN if
# set (for example CHECKLEIN="docker run --rm ghcr.io/checklein/checklein:<version>"),
# else from PATH, else built from this checkout with cargo.
set -euo pipefail

HOST="${1:-localhost:8080}"
cd "$(dirname "$0")/.."
HEADERS="$(mktemp)"
trap 'rm -f "$HEADERS"' EXIT

show() { tr -d '\r' | grep -iE '^HTTP|^Checklein-' || true; }

checklein() {
  if [ -n "${CHECKLEIN:-}" ]; then
    $CHECKLEIN "$@"
  elif command -v checklein >/dev/null; then
    command checklein "$@"
  elif command -v cargo >/dev/null; then
    cargo run -q -p checklein-cli -- "$@"
  else
    echo "demo.sh: no checklein binary found; install it or set CHECKLEIN" >&2
    exit 1
  fi
}

echo "== 1. Claims to be ChatGPT, no signature"
curl -s -i "http://$HOST/" -A "Mozilla/5.0 (compatible; ChatGPT-User/1.0)" | show

checklein sign-test-request "$HOST" > "$HEADERS"
echo
echo "== 2. Signed by a trusted agent operator"
curl -s -i "http://$HOST/" -H @"$HEADERS" | show

echo
echo "== 3. The same signed request, replayed"
curl -s -i "http://$HOST/" -H @"$HEADERS" | show

echo
echo "== 4. Client forges Checklein headers"
curl -s -i "http://$HOST/" -H "Checklein-Assurance: 4" -H "Checklein-Operator: https://trusted.example" | show
