#!/usr/bin/env bash
# End-to-end check on a local kind cluster: an ingress controller, the Helm chart,
# the demo app, then `checklein selftest --via` through the real controller.
#
#   deploy/kubernetes/kind.sh traefik           # or: ingress-nginx
#
# Needs docker, kind, kubectl and helm. Builds the image from this checkout unless
# IMAGE is set (for example IMAGE=ghcr.io/checklein/checklein:<version>). The checklein
# binary for selftest comes from $CHECKLEIN, else PATH, else cargo.
# KEEP=1 leaves the cluster running; CLUSTER names it (default checklein-e2e).
#
# Exits non-zero if any check fails, so CI runs it as is.
set -euo pipefail

CONTROLLER="${1:-}"
case "$CONTROLLER" in
  traefik | ingress-nginx) ;;
  *) echo "usage: $0 traefik|ingress-nginx" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/../.."
CLUSTER="${CLUSTER:-checklein-e2e}"
CTX="kind-$CLUSTER"
PORT="${PORT:-18080}"
# Pinned, so this check doesn't change under us.
TRAEFIK_CHART=43.4.0
INGRESS_NGINX_CHART=4.15.1

checklein() {
  if [ -n "${CHECKLEIN:-}" ]; then
    $CHECKLEIN "$@"
  elif type -P checklein >/dev/null; then # -P: not this function
    command checklein "$@"
  else
    cargo run -q -p checklein-cli -- "$@"
  fi
}
k() { kubectl --context "$CTX" "$@"; }
h() { helm --kube-context "$CTX" "$@"; }

PF=""
cleanup() {
  if [ -n "$PF" ]; then
    kill "$PF" 2>/dev/null || true
    wait "$PF" 2>/dev/null || true
  fi
  if [ -z "${KEEP:-}" ] && [ -n "${CREATED:-}" ]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== cluster $CLUSTER"
if ! grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)"; then
  kind create cluster --name "$CLUSTER" --wait 120s >/dev/null
  CREATED=1
fi

if [ -z "${IMAGE:-}" ]; then
  IMAGE=checklein:e2e
  echo "== building $IMAGE from this checkout"
  docker build -q -t "$IMAGE" . >/dev/null
fi
kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null
REPO="${IMAGE%:*}"
TAG="${IMAGE##*:}"

echo "== installing $CONTROLLER"
if [ "$CONTROLLER" = traefik ]; then
  h repo add traefik https://traefik.github.io/charts >/dev/null 2>&1 || true
  h repo update traefik >/dev/null
  h upgrade --install traefik traefik/traefik -n traefik --create-namespace \
    --version "$TRAEFIK_CHART" --set service.spec.type=ClusterIP --wait --timeout 5m >/dev/null
  SVC="-n traefik svc/traefik"
else
  h repo add ingress-nginx https://kubernetes.github.io/ingress-nginx >/dev/null 2>&1 || true
  h repo update ingress-nginx >/dev/null
  h upgrade --install ingress-nginx ingress-nginx/ingress-nginx -n ingress-nginx --create-namespace \
    --version "$INGRESS_NGINX_CHART" --set controller.service.type=ClusterIP --wait --timeout 5m >/dev/null
  SVC="-n ingress-nginx svc/ingress-nginx-controller"
fi

echo "== installing the Checklein chart (trusts only the public RFC 9421 test key: demo only)"
h upgrade --install checklein deploy/helm/checklein -n checklein --create-namespace \
  -f "deploy/kubernetes/$CONTROLLER/values.yaml" \
  --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy=Never \
  --set-json "trustLists={\"trust-list.json\":$(cat examples/trust-list.json)}" \
  --wait --timeout 3m >/dev/null

echo "== deploying the demo app behind $CONTROLLER"
k apply -f deploy/kubernetes/app.yaml >/dev/null
# A fresh Ingress, in case an earlier run left one for the other controller.
k -n demo delete ingress whoami --ignore-not-found >/dev/null
k apply -f "deploy/kubernetes/$CONTROLLER/ingress.yaml" >/dev/null
k -n demo rollout status deploy/whoami --timeout=120s >/dev/null

# kubectl itself, not the k() wrapper, so $! is the process cleanup must stop.
# shellcheck disable=SC2086 # SVC is "-n <ns> svc/<name>"
kubectl --context "$CTX" port-forward $SVC "$PORT:80" >/dev/null 2>&1 &
PF=$!
sleep 2
if ! kill -0 "$PF" 2>/dev/null; then
  echo "FAIL  port-forward to $CONTROLLER exited (is port $PORT in use? set PORT)"
  exit 1
fi
code=000
for _ in $(seq 1 180); do
  # The ingress controller needs a moment to pick up the new Ingress.
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/" || true)
  [ "$code" = 200 ] && break
  sleep 1
done
if [ "$code" != 200 ]; then
  echo "FAIL  $CONTROLLER never routed the demo app (last status $code)"
  exit 1
fi

echo "== selftest through $CONTROLLER"
checklein selftest --via "http://127.0.0.1:$PORT/"

echo "== only the ingress controller can reach Checklein (NetworkPolicy)"
probe() {
  k -n "$1" run "np-probe-$RANDOM" --rm -i --restart=Never --image=busybox:1.37 --quiet -- \
    wget -q -T 5 -O /dev/null http://checklein.checklein.svc.cluster.local:8787/healthz >/dev/null 2>&1
}
# Positive control first, so a probe that fails for another reason isn't a pass.
if ! probe "$CONTROLLER"; then
  echo "FAIL  a pod in the $CONTROLLER namespace could not reach Checklein"
  exit 1
fi
echo "PASS  a pod in the $CONTROLLER namespace reached Checklein"
if probe demo; then
  echo "FAIL  a pod in namespace demo reached Checklein directly"
  exit 1
fi
echo "PASS  a pod in namespace demo was refused"
