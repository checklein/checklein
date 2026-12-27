# Checklein on Kubernetes

Run `checklein serve` in the cluster with the Helm chart, and have your ingress controller ask it about each request before passing the request on. The app sees the verdict in `Checklein-*` headers; you don't change the app.

```
client ──► ingress controller ──► your app (+ Checklein-* headers)
                │  ▲
                ▼  │ 200 + Checklein-* headers, or 403
        checklein (Helm chart)
```

## Pick your controller

| Controller | Files | Chart setting | Status |
| --- | --- | --- | --- |
| **Traefik** (ForwardAuth middleware) | [`traefik/`](traefik/) | `forwarded: x-forwarded` | Recommended. Verified on kind. |
| **ingress-nginx** (`auth-url` annotation) | [`ingress-nginx/`](ingress-nginx/) | `forwarded: x-original-url` | Verified on kind. The community controller was [retired in March 2026](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) and gets no security fixes: use this only where it already runs. |
| **Gateway API** | | | Not yet. The standard external-auth filter ([GEP-1494](https://github.com/kubernetes-sigs/gateway-api/issues/1494)) is still experimental; implementation-specific policies (Envoy Gateway, Cilium) work differently per controller. On the roadmap. |

`forwarded` matters for security. Each controller writes a different set of headers describing the original request and passes the client's other headers through untouched; Checklein must read only the controller's. With the wrong setting every request is refused (it fails closed), and `checklein selftest --via` says so. See [Which forwarding headers Checklein reads](../README.md#which-forwarding-headers-checklein-reads).

## Try it on a laptop

Needs Docker, [kind](https://kind.sigs.k8s.io/), kubectl and Helm. Creates a throwaway cluster, installs the controller, the chart (built from this checkout) and a demo app, then checks the whole path:

```bash
deploy/kubernetes/kind.sh traefik          # or: ingress-nginx
```

It trusts only the public RFC 9421 test key, so it is a demo, not a configuration to copy. `KEEP=1` leaves the cluster running for a look around; `kind delete cluster --name checklein-e2e` removes it.

## Install in your cluster

1. **Install the chart** with your controller's values, plus your trust lists:

   ```bash
   helm install checklein deploy/helm/checklein -n checklein --create-namespace \
     -f deploy/kubernetes/traefik/values.yaml \
     -f my-values.yaml
   ```

   This installs from a checkout; use the tag of a release (`git checkout v0.4.0`), because the chart's default image is the Checklein release matching the chart (`appVersion`).

   Releases after 0.4.0 also publish the chart to GHCR, so you don't need a checkout. Put your controller's values (`forwarded`, `networkPolicy.from`) in `my-values.yaml`:

   ```bash
   helm install checklein oci://ghcr.io/checklein/charts/checklein --version <version> \
     -n checklein --create-namespace -f my-values.yaml
   ```

2. **Wire the controller** to `http://checklein.checklein.svc.cluster.local:8787/check`, as in [`traefik/ingress.yaml`](traefik/ingress.yaml) (a Middleware referenced by your Ingress) or [`ingress-nginx/ingress.yaml`](ingress-nginx/ingress.yaml) (two annotations on your Ingress). Copy all five `Checklein-*` response headers onto the upstream request, so client-sent copies are replaced.

3. **Check the path** through the controller to any endpoint that echoes request headers (for example the `traefik/whoami` app in [`app.yaml`](app.yaml)). Exits non-zero on a misconfiguration:

   ```bash
   checklein selftest --via https://your-site.example/echo
   ```

## Chart values

All values with comments are in [`values.yaml`](../helm/checklein/values.yaml). The ones you'll set:

| Value | Default | Meaning |
| --- | --- | --- |
| `forwarded` | `x-forwarded` | Headers your controller writes: `x-forwarded` (Traefik) or `x-original-url` (ingress-nginx). |
| `trustLists` | `{}` | Trust lists by file name: a JSON object (unsigned) or a string (signed `.jws`). Or `existingTrustListConfigMap` with `existingTrustListFiles`. |
| `trustListKeys`, `requireSignedTrustLists` | `[]`, `false` | Publisher keys signed lists must verify against. |
| `denyOn` | `[]` | Decisions to block besides `deny` (for example `[challenge]`). Empty is shadow mode: report, don't block. |
| `fetch` | `false` | Fetch unknown operators' key directories live (needs egress). |
| `mcpConfig`, `resourceMetadata`, `requireDelegation` | off | MCP OAuth bearer-token verification. |
| `receipts.*` | off | Signed, hash-chained receipts on a volume, with the signing seed from a Secret. Needs `replicaCount: 1`. |
| `networkPolicy.from` | `traefik` and `ingress-nginx` namespaces | Who may reach Checklein: your controller only. |

The pod runs as non-root with a read-only root filesystem, no capabilities and no service-account token.

## Things to know

- **One replica.** Replay protection is in memory, per pod: with several replicas, a replay sent to another pod within the signature's validity window isn't recognized. A shared replay store is on the roadmap ([Redis, help wanted](https://github.com/checklein/checklein/issues/6)).
- **Only the controller may reach Checklein.** It believes the forwarding headers it reads, so the chart ships a NetworkPolicy allowing your controller's namespace only. Your CNI must enforce NetworkPolicy (kind's default does; check yours). On k3s, Traefik runs in `kube-system`: set `networkPolicy.from` accordingly.
- **TLS termination.** If TLS ends before the controller (a cloud load balancer), the scheme Checklein sees is `http`. That only matters for signatures covering `@target-uri`; Web Bot Auth signatures cover `@authority`.
- **Bodies aren't forwarded** to Checklein, so signatures covering `Content-Digest` can't be checked in forward-auth mode.

## Verified

`deploy/kubernetes/kind.sh` runs in CI for both controllers on every pull request. Last verified by hand on 2026-12-24 with kind 0.33 (Kubernetes 1.37), Traefik chart 43.4.0 (Traefik 3.8.3) and ingress-nginx chart 4.15.1 (controller 1.15.1): all five `selftest --via` checks pass, and a pod outside the controller's namespace is refused.
