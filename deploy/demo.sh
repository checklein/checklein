#!/usr/bin/env bash
# Sends four requests through a running demo stack and shows what the app received.
#
#   docker compose -f deploy/nginx/compose.yml up -d   # or traefik / caddy
#   deploy/demo.sh                                              # default: localhost:8080
#
# The signed request comes from `checklein sign-test-request`, which uses the
# published RFC 9421 test key that examples/trust-list.json trusts. Demo only:
# that private key is public. The checklein command is $CHECKLEIN if set, else the
# binary on PATH, else the Docker image, so the demo needs only Docker and curl.
# To sign with this checkout: CHECKLEIN="cargo run -q -p checklein-cli --"
set -euo pipefail

HOST="${1:-localhost:8080}"
IMAGE="ghcr.io/checklein/checklein:0.4"
cd "$(dirname "$0")/.."
HEADERS="$(mktemp)"
trap 'rm -f "$HEADERS"' EXIT

show() { tr -d '\r' | grep -iE '^HTTP|^Checklein-' || true; }

# Not named checklein: `command -v checklein` would then find this function.
run_checklein() {
  if [ -n "${CHECKLEIN:-}" ]; then
    $CHECKLEIN "$@"
  elif command -v checklein >/dev/null; then
    checklein "$@"
  elif command -v docker >/dev/null; then
    # Signing needs no network; the server's replies come from curl on the host.
    docker run --rm --network none "$IMAGE" "$@"
  else
    echo "demo.sh: found neither checklein nor docker; install one or set CHECKLEIN" >&2
    exit 1
  fi
}

echo "== 1. Claims to be ChatGPT, no signature"
curl -s -i "http://$HOST/" -A "Mozilla/5.0 (compatible; ChatGPT-User/1.0)" | show

run_checklein sign-test-request "$HOST" > "$HEADERS"
echo
echo "== 2. Signed by a trusted agent operator"
curl -s -i "http://$HOST/" -H @"$HEADERS" | show

echo
echo "== 3. The same signed request, replayed"
curl -s -i "http://$HOST/" -H @"$HEADERS" | show

echo
echo "== 4. Client forges Checklein headers"
curl -s -i "http://$HOST/" -H "Checklein-Assurance: 4" -H "Checklein-Operator: https://trusted.example" | show
