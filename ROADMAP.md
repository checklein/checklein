# Roadmap

Checklein moves forward a little every day: one small, tested change per day, opened as a pull request for the maintainer to review and merge. This file is the plan that daily work follows. It is revised as the project learns: items get split, reordered, added or dropped.

**Current release:** v0.4.0 (Web Bot Auth, MCP OAuth with L3 delegation, signed trust lists, receipt checkpoints, forward-auth server, Docker image, Helm chart for Kubernetes, `checklein demo`, Homebrew formula).

## How daily work picks and lands a change

1. **Finish before starting.** If a daily pull request is open with failing CI, merge conflicts or unanswered review comments from the maintainer, today's work is fixing it.
2. **Otherwise take the first unchecked item in "Next" that is free.** Skip items marked **(needs maintainer)**, items reserved for contributors (see below), and items whose issue is assigned or has an open pull request from someone else. If the item won't fit in one day (roughly 300 changed lines including tests), split it into smaller items here and do the first.
3. **One change, fully done:** code, tests (and conformance vectors when behavior changes), docs, and a line under `[Unreleased]` in `CHANGELOG.md`.
4. **Checks must pass locally:** `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all`, and `checklein conformance` on both vector sets.
5. **Update this file:** tick the item, add anything discovered, reorder if priorities changed. Keep edits line-local so open pull requests don't conflict.
6. **Write the day's journal entry** in `docs/journal/YYYY-MM-DD.md`, including a **Community** section listing new outside issues, pull requests and discussions since the last entry, so the maintainer can answer them within a day.
7. **Open one pull request** from a `daily/YYYY-MM-DD-<slug>` branch. Never push to `main`, merge, tag, release, or change repository settings.
8. **Pause when the queue is full:** with three or more daily pull requests open, don't open another; record that in the journal. Pull requests from contributors don't count toward this.

Items marked **(needs maintainer)** depend on a decision, an account or an outside party. Daily work skips them and notes them.

### Contributors first

- Items marked **(good first issue #N)** are reserved for newcomers. Daily work never takes them.
- Items marked **(help wanted #N)** are offered to contributors first. Daily work may take one only after 21 days with no one assigned, no claim in the issue, and no open pull request for it; it then says so in the issue's pull request.
- Daily work never comments on, labels, assigns or closes other people's issues, pull requests or discussions. The maintainer answers the community; the journal makes sure nothing is missed.
- Contributors: pick any issue labeled [good first issue](https://github.com/checklein/checklein/labels/good%20first%20issue) or [help wanted](https://github.com/checklein/checklein/labels/help%20wanted), comment to claim it, and ask anything.

## Milestone: launch readiness

The public launch (blog post, Show HN, LinkedIn, standards and MCP communities) waits until a newcomer can succeed on the first try and at least one real user stands behind it. When every box below is ticked, the journal says **launch-ready** and the maintainer publishes the launch kit.

- [x] **One-command first try:** `checklein demo` runs from the Docker image with no Rust toolchain (see the `checklein demo` item in Next)
- [x] **Kubernetes path:** the Helm chart and the Traefik and ingress-nginx examples are merged, checked end to end on kind in CI
- [x] **Release:** v0.4.0 is published with both of the above (daily work prepares the release pull request; tagging is the maintainer's) **(needs maintainer: tag and release)**
- [ ] **A real user:** at least one design partner runs Checklein in shadow mode, ideally willing to be named in `ADOPTERS.md` **(needs maintainer: outreach)**
- [x] **No open bugs from early users:** no open issue labeled `bug` reported by someone outside the project

Daily work ticks a box only when the criterion is verifiably met on `main` (merged items, a published release, the issue list). The design-partner box is ticked by the maintainer.

## Next

Ordered by priority. Each item is meant to fit one day.

- [x] `SECURITY.md`: how to report a vulnerability privately (GitHub private advisories), supported versions, what's in and out of scope
- [x] Enable GitHub private vulnerability reporting in the repository settings; the link in `SECURITY.md` depends on it **(needs maintainer: repository setting)**
- [x] CI: `cargo audit` (or `cargo-deny`) job for known-vulnerable dependencies and licenses
- [x] `ADOPTERS.md`: a short list organizations and projects can add themselves to (name, link, how they use Checklein), linked from the README
- [x] CLI: `checklein sign-test-request <host>`, moving the signing example into the binary so `deploy/demo.sh` and first tries need no Rust toolchain
- [x] CLI: `checklein demo`: one command in the Docker image that starts a forward-auth server and a tiny echo app in-process, sends the four demo cases, and prints what the app received (spoofed, signed, replayed, forged)
- [x] Kubernetes: examples for Traefik (ForwardAuth middleware, recommended) and ingress-nginx (`auth-url`; retired in March 2026, for clusters that still run it), with `deploy/kubernetes/kind.sh` checking each end to end on kind (`selftest --via` and the NetworkPolicy), in CI
- [x] Kubernetes: Helm chart (`deploy/helm/checklein`): Deployment, Service, NetworkPolicy, config for trust lists and MCP, receipt key from a Secret; lint, render and guard-rail checks in CI (`scripts/test-helm-chart.sh`)
- [ ] Kubernetes: Gateway API example once its external-auth filter (GEP-1494, experimental in Gateway API 1.6) is in a maintained implementation that runs on kind (Cilium 1.20 and agentgateway have it), checked by `kind.sh` like the others
  - [x] `serve --forwarded ext-authz`: the filter sends no `X-Forwarded-*`, only its own method, `Host` and path, without the query
  - [ ] The example itself (`deploy/kubernetes/gateway-api`, agentgateway) and a `kind.sh gateway-api` mode in CI. agentgateway 1.7.0 with the Gateway API 1.7.0 experimental CRDs works on kind; its proxy runs in the Gateway's own namespace, so the NetworkPolicy must select it by pod label
- [ ] Release workflow: publish the Helm chart to GHCR as an OCI artifact (`oci://ghcr.io/checklein/charts/checklein`) with each release, and install it from there in the docs
- [x] CI: build the Docker image on pull requests and run `checklein demo` in it, so the one-command first try can't silently break
- [x] Prepare the v0.4.0 release pull request (version bump, changelog section, image tags in docs, the internal crate versions in `[workspace.dependencies]`, the chart's `version` and `appVersion`, release notes that point to the `serve` security advisory) once `checklein demo` and both Kubernetes items are merged; the maintainer tags it and publishes the advisory
- [ ] After v0.4.0 is published: make `deploy/demo.sh` fall back to the 0.4 Docker image (not cargo) when no `checklein` is on `PATH`, so the demo needs only Docker
- [x] Prepare the crates for crates.io: package metadata, a README per published crate, `cargo publish --dry-run` in CI
- [ ] Check that the CI `cargo publish --workspace --dry-run` job still passes once a version is on crates.io (it may refuse a version that already exists); switch it to `cargo package --workspace` if so
- [ ] Publish the crates to crates.io so `cargo install checklein-cli` works **(needs maintainer: crate names and ownership)**
- [x] Release workflow: generate a Homebrew formula (version, URLs and checksums of the macOS and Linux binaries) as a release asset
- [ ] Homebrew tap so `brew install checklein/tap/checklein` works **(needs maintainer: create the checklein/homebrew-tap repository)**
- [ ] After the tap exists: publish each release's `checklein.rb` to it from the release workflow, and add `brew install` to the README **(needs maintainer: a token that can write to the tap)**
- [ ] `serve`: an inspect mode that answers with a readable diagnosis of the request's agent credentials (JSON and a simple HTML page: what was found, what verified, why not), the building block for the hosted service below
  - [x] JSON diagnosis: `checklein serve --inspect`
  - [ ] Simple HTML page of the same diagnosis for browsers (chosen by `Accept`), with every value from the request escaped
- [ ] Hosted "check my agent" service: agent builders point their agent at it and see what a site would see **(needs maintainer: domain, hosting and abuse limits)**
- [ ] CI: build with the minimum supported Rust version (1.95) so `rust-version` stays true
- [ ] Interop tests: update the `web-bot-auth` dev-dependency from 0.7 to the current release, and drop the RUSTSEC-2026-0620 entry from `deny.toml` if it no longer pulls in `curve25519-dalek` 4
- [ ] CI: 30-second fuzz smoke run of each target on pull requests (the weekly job stays)
- [ ] `serve`: write a final receipt checkpoint on shutdown (SIGTERM/SIGINT), so the uncovered tail is as small as possible
- [ ] Fix the stale `TrustList` doc comment in `checklein-core` (it says list signatures are not implemented); fold into the rollback item below
- [ ] Trust lists: rollback protection, remembering the highest version seen per list in a small state file and refusing older ones
- [ ] `serve`: `/metrics` endpoint (Prometheus text) with request, decision and assurance counters and verify latency
- [ ] `serve`: optional JSON access log (`--log-format json`) **(good first issue #2)**
- [ ] Benchmarks (criterion) for `verify` on Web Bot Auth and MCP requests, to back the latency claims in the design **(help wanted #4)**
- [ ] Shared replay store: define the contract for multi-instance deployments (TTL semantics, failure mode), with a file-backed reference implementation for tests
- [ ] Shared replay store: Redis implementation behind a feature flag, with a container-based test **(help wanted #6)**
- [ ] MCP OAuth, DPoP (RFC 9449), step 1: parse and verify the DPoP proof JWT (`htm`, `htu`, `iat`, `jti`, `ath`)
- [ ] MCP OAuth, DPoP step 2: bind `cnf.jkt` to the proof key, replay-protect `jti`, vectors for each failure
- [ ] MCP OAuth: token introspection (RFC 7662) for opaque tokens, with caching and the SSRF-guarded fetcher
- [ ] Web Bot Auth: verify the signature on fetched key directories (http-message-signatures-directory), and record it in the finding
- [ ] Envoy `ext_authz` (HTTP mode) example and a test of its header contract **(good first issue #3)**
- [ ] `serve` config file (TOML) as an alternative to long flag lists **(help wanted #5)**
- [ ] A2A signed Agent Card adapter (detached JWS over the JCS-canonicalized card), trust-list driven

## Later

Bigger pieces. Split into day-sized items before starting.

- Async key resolution for high-throughput servers
- Policy engine hooks: Cedar first, then OPA
- WASM build and bindings: TypeScript, then Python and Go
- MCP server middleware for the TypeScript and Python SDKs **(help wanted #7)**
- Transparency-log anchoring for receipt checkpoints
- Dispute bundle export (`checklein export`) and offline `verify-bundle`
- Visa TAP and Mastercard Agent Pay signature profiles **(needs maintainer: directory access terms)**
- AP2 / Verifiable Intent mandates, KYAPay

## Done

Released work lives in [CHANGELOG.md](CHANGELOG.md). Daily progress lives in [docs/journal/](docs/journal/).
