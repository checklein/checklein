# checklein-serve

A forward-auth HTTP server for Checklein. Your existing reverse proxy (nginx `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`) asks it about each request; it answers 200 with `Checklein-*` headers the proxy copies upstream, or 403 when the decision is `deny` (or listed in `deny_on`).

**Security:** forwarding headers are trusted as sent. Listen only where the proxy, and nothing else, can reach it.

Most people run it through the `checklein serve` command in [`checklein-cli`](https://crates.io/crates/checklein-cli) or the Docker image. Proxy examples: [`deploy/`](https://github.com/checklein/checklein/tree/main/deploy).

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
