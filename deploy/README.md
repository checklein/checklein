# Deploying Checklein in front of an app

`checklein serve` is a forward-auth server: your existing reverse proxy asks it about each request before passing the request on. You don't change the app.

```
client ──► proxy (nginx / Traefik / Caddy) ──► your app
              │  ▲
              ▼  │ 200 + Checklein-* headers, or 403
          checklein serve
```

## What the proxy gets back

| Status | When |
| --- | --- |
| 200 | Let the request through. Copy the `Checklein-*` headers upstream. |
| 403 | The decision is `deny`, or is listed with `--deny-on` (for example `--deny-on challenge`). |
| 400 | A forwarding header `--forwarded` names is missing or malformed. The proxy treats it as a refusal; Checklein's log names the header. |

Headers on every 200 and 403. All five are always present (`none` for an unknown operator or no flags), so a proxy copying them overwrites client-sent copies:

| Header | Example |
| --- | --- |
| `Checklein-Decision` | `allow`, `rate_limit`, `challenge`, `pass`, `deny` |
| `Checklein-Assurance` | `0`–`4` |
| `Checklein-Operator` | `https://chatgpt.com` |
| `Checklein-Flags` | `unverified_agent_claim` |
| `Checklein-Verdict` | `ck_6774a1d0_0` (matches the receipt) |

By default only `deny` blocks. `rate_limit`, `challenge` and `pass` are reported, and your proxy or bot defenses act on `Checklein-Decision`. Checklein never makes a site less protected than it was.

## Which forwarding headers Checklein reads

A proxy describes the original request in headers it writes itself, and passes every other header through from the client unchanged. Checklein must read only the ones your proxy writes, so `--forwarded` names them:

| `--forwarded` | Reads (all required) | Proxies |
| --- | --- | --- |
| `x-forwarded` (default) | `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Uri` | Traefik `ForwardAuth`, Caddy `forward_auth`, nginx `auth_request` as in [`nginx/nginx.conf`](nginx/nginx.conf) |
| `x-original-url` | `X-Original-URL` (absolute), `X-Original-Method` | Kubernetes ingress-nginx (`auth-url`) |
| `ext-authz` | No extra headers: the auth call's own method and `Host`, and the path after `/check` | Gateway API `ExternalAuth` filter with `protocol: HTTP` and `path: /check` |

The other set is ignored, and so is `Host`. A missing header is refused with 400 rather than guessed. Every remaining header is treated as part of the original request; Web Bot Auth reads `Signature`, `Signature-Input` and `Signature-Agent` from them. Bodies are not forwarded, so a signature covering `Content-Digest` cannot be checked in this mode.

**With `ext-authz`**, the gateway never says whether the request was `http` or `https`, and may drop the query string without a trace (agentgateway 1.7 does). So a signature covering `@target-uri`, `@request-target`, `@query` or `@scheme` is reported as invalid: accepting it would also accept the same signature with a query added. `@authority`, `@method` and `@path` work as usual. The gateway sends only the client headers you allow: list `User-Agent`, `Signature`, `Signature-Input` and `Signature-Agent`. Always set `path: /check`: a call without that prefix is refused, except `/healthz`, which is Checklein's own health check and always answers 200.

**Why this matters:** if Checklein read a header the proxy doesn't write, a client could set it and choose the host or path a signature is checked against, for example to replay a trusted agent's signature made for another site. `checklein selftest --via` tries exactly that and fails if it works.

**Trust boundary:** forwarding headers are believed as sent. Expose `checklein serve` only to the proxy: the default `--listen` is `127.0.0.1:8787`, in Docker keep the port off the public network, and in Kubernetes use the chart's NetworkPolicy.

## Examples

| Proxy | Files | Verified live (2026-11-07) |
| --- | --- | --- |
| nginx 1.27 | [`nginx/nginx.conf`](nginx/nginx.conf), [`nginx/compose.yml`](nginx/compose.yml) | Yes: all four demo cases |
| Traefik v3.5 | [`traefik/dynamic.yml`](traefik/dynamic.yml), [`traefik/compose.yml`](traefik/compose.yml) | Yes: all four demo cases, plus a 403 with `--deny-on challenge` |
| Caddy 2.10 | [`caddy/Caddyfile`](caddy/Caddyfile), [`caddy/compose.yml`](caddy/compose.yml) | Yes: all four demo cases |

On Kubernetes, use the Helm chart with the Traefik or ingress-nginx examples in [`kubernetes/`](kubernetes/README.md).

The Traefik example uses the file provider rather than Docker labels. It works outside Docker, and it avoids Traefik v3.5's Docker provider failing against Docker Engine 29 (API version mismatch).

No proxy at hand? `checklein demo` plays all four cases below in one process (forward-auth server, echo app and an nginx-style proxy on loopback) and needs no Docker or Rust toolchain.

Try one (needs Docker, and the `checklein` binary for the signed request: on your `PATH`, from `CHECKLEIN="docker run --rm ghcr.io/checklein/checklein:<version>"`, or built from this checkout with cargo):

```bash
docker compose -f deploy/nginx/compose.yml up -d    # or traefik / caddy; pulls ghcr.io/checklein/checklein
deploy/demo.sh
```

The whoami app echoes the request it received, so the output shows what your app would see:

| Case | `Checklein-Decision` | `Checklein-Assurance` | Notes |
| --- | --- | --- | --- |
| Claims to be ChatGPT, no signature | `pass` | `0` | `Checklein-Flags: unverified_agent_claim` |
| Signed by a trusted operator | `allow` | `2` | `Checklein-Operator: https://signature-agent.test` |
| Same signed request replayed | `challenge` | `0` | 403 instead with `--deny-on challenge` |
| Client sends forged `Checklein-*` headers | `pass` | `0` | Forged values overwritten; the app sees one copy |

To sign your own test requests:

```bash
checklein sign-test-request localhost:8080 > agent-headers.txt
curl -i http://localhost:8080/ -H @agent-headers.txt
```

It signs with the published RFC 9421 test key (operator `https://signature-agent.test`, trusted by [`examples/trust-list.json`](../examples/trust-list.json)), so it is for demos only: never trust that key in production. The headers are valid for 60 seconds and, with replay protection on, for one request.

## Protecting an MCP server

Put Checklein in front of an MCP server to verify OAuth access tokens and require a user-delegated token:

```bash
checklein serve \
  --mcp-config mcp-config.json \
  --require-delegation \
  --resource-metadata https://mcp.example.com/.well-known/oauth-protected-resource
```

`mcp-config.json` (see [`examples/mcp-config.json`](../examples/mcp-config.json)):

```json
{
  "resource": ["https://mcp.example.com/mcp"],
  "issuers": [{ "issuer": "https://auth.example.com", "jwks_uri": "https://auth.example.com/.well-known/jwks.json" }],
  "subject_key": "<32 hex characters from: openssl rand -hex 16>"
}
```

| Request | Answer |
| --- | --- |
| Valid user token for this resource | `200`, `Checklein-Assurance: 3`, `Checklein-Decision: allow` |
| Valid machine (client-credentials) token | `401` step-up when `--require-delegation` is set, otherwise `200` at assurance 2 |
| No token | `401`, `WWW-Authenticate: Bearer resource_metadata="..."` |
| Expired, wrong audience, untrusted issuer, forged | `401`, `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."` |

`resource` must match the `aud` your authorization server puts in tokens for this MCP server (RFC 8707). Keep `subject_key` stable: it pseudonymizes user IDs, so the same user maps to the same `subject_ref` across restarts. The raw subject never leaves Checklein.

**Provider notes**

| Authorization server | Settings |
| --- | --- |
| Keycloak | Client attribute `access.token.header.type.rfc9068: true` (issues `at+jwt`); an audience mapper for `resource`; `"machine_token_claims": [{"claim": "preferred_username", "prefix": "service-account-"}]`. Verified with `scripts/interop-keycloak.sh` |
| Auth0 | `"accept_jwt_typ": true` (Auth0 issues `typ: JWT`); machine tokens are detected from `gty: client-credentials` |
| Okta | Machine tokens use `sub == client_id` and are detected automatically; set `accept_jwt_typ` if your tokens use `typ: JWT` |

Auth0 and Okta rows follow their published token formats and have not been tested live yet.

## Check your own deployment

`checklein selftest` sends a spoofed agent, a signed test request, a replay and forged `Checklein-*` headers, and reports PASS, FAIL or SKIP for each:

```bash
# The serve endpoint directly, playing the proxy
checklein selftest --serve http://127.0.0.1:8787

# The whole path through your proxy, to an endpoint that echoes request headers
# (for example traefik/whoami routed at /checklein-echo)
checklein selftest --via https://staging.example.com/checklein-echo

# The same, with nothing installed but Docker
docker run --rm ghcr.io/checklein/checklein:0.4 selftest --via https://staging.example.com/checklein-echo
```

The signed check uses the public RFC 9421 test key, so it reports SKIP unless that key is trusted (as in `examples/trust-list.json`). In production, SKIP is the correct result. Any FAIL exits non-zero, so `selftest` can run in a deploy pipeline.

## Inspect an agent's requests

Building an agent? Run Checklein in inspect mode and send the agent to it. Any path and method works:

```bash
checklein serve --inspect --trust-list examples/trust-list.json
checklein sign-test-request 127.0.0.1:8787 > agent-headers.txt
curl http://127.0.0.1:8787/ -H @agent-headers.txt
```

The answer is JSON. Start with `summary` and `notes`:

| Field | What it says |
| --- | --- |
| `summary` | One sentence: verified, or the reason it was not |
| `decision`, `assurance`, `operator`, `flags`, `verdict`, `evaluated_at` | The verdict a site with the same configuration would get |
| `request` | The method, URL and User-Agent as Checklein saw them. A signature for another host or scheme fails, so compare the URL first |
| `signatures` | Each HTTP signature found: label, tag, key ID, algorithm, validity and covered components |
| `credentials` | One entry per credential checked: `valid` or `invalid`, with the reason, key provenance and warnings |
| `notes` | What was sent but not checked (another signature tag, a missing `Signature` header, an `Authorization` header with no MCP configuration), and why assurance stopped at 1 |

`Authorization` values and signature bytes are never repeated in the answer. Behind a TLS-terminating proxy, pass `X-Forwarded-Proto` (and `X-Forwarded-Host` if `Host` changes); without them the request counts as plain `http` to `Host`.

**Never point a proxy's forward-auth at an inspect server.** It answers 200 whatever the verdict, which a proxy reads as "let it through". As a safeguard it answers 403 to any request with `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Original-Method`, `X-Original-URI` or `X-Original-URL`, which the nginx, Traefik and Caddy setups above send. A proxy that sends none of them is not caught. `--inspect` can't be combined with `--deny-on`, `--resource-metadata` or the receipt flags.

## Useful flags

```bash
checklein serve \
  --listen 127.0.0.1:8787 \
  --trust-list trust-list.jws --trust-list-key <publisher public key> --require-signed-trust-lists \
  --fetch \
  --receipts receipts.jwsl --receipt-key receipt-key.hex --rp https://your.site \
  --checkpoints /other-volume/checkpoints.jwsl --checkpoint-every 100 \
  --deny-on challenge
```

## Signing your trust list

```bash
checklein keygen --out publisher.hex                       # prints the public key ("x")
checklein trust-list sign trust-list.json --key publisher.hex --valid-days 7 > trust-list.jws
checklein trust-list verify trust-list.jws --publisher-key <x>
```

Re-sign before the list expires (a weekly job works). An expired list is refused, so revocations can't be frozen out by replaying an old file.

## Auditing receipts

```bash
checklein verify-chain receipts.jwsl --public-key <receipt key x> --checkpoints /other-volume/checkpoints.jwsl
```

Keep checkpoints on different storage from the log (another volume, bucket or host). Someone who can rewrite both can rewrite history; someone who can only cut the log short is caught.
