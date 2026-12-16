# Security policy

Checklein sits on other people's request path and decides which agents to trust, so security reports are very welcome.

## Reporting a vulnerability

**Please don't put vulnerability details in a public issue, pull request or discussion.**

Report privately through GitHub: [open a private advisory](https://github.com/checklein/checklein/security/advisories/new) (the "Report a vulnerability" button on the repository's Security tab). Only the maintainers and people you add can see it.

If that form is not available to you, open a public issue that says only that you have a security report and need a private channel. Leave out the affected component and any details.

A useful report includes:

- the version or commit, and how Checklein was run (`verify`, `serve`, Docker image, library) with the relevant flags
- a request, token, trust list or receipt log that shows the problem, ideally as a conformance vector (see `vectors/`)
- what you expected and what happened
- the impact you see

Use test keys and throwaway tokens. Don't send real credentials or other people's data, and test only against deployments you run or have permission to test.

## What happens next

The maintainers confirm the report, work on a fix in the private advisory, and agree on a disclosure date with you. The fix ships in a release with an entry under "Security" in [CHANGELOG.md](CHANGELOG.md) and a published advisory, which credits you unless you prefer otherwise. Where it makes sense, the fix comes with a conformance vector or fuzz seed so that it stays fixed.

## Supported versions

Checklein is pre-1.0. Security fixes go into a new release of the latest minor version only; older minor versions don't get backports.

| Version | Security fixes |
| --- | --- |
| Latest minor release ([releases](https://github.com/checklein/checklein/releases)) | Yes |
| Older releases | No, please upgrade |
| `main` | Fixed there first; not a supported release |

## In scope

Anything that breaks a promise Checklein makes, for example:

- **Verification bypass:** a forged, expired, replayed, wrong-audience or tampered credential is accepted, or a request gets a higher assurance level than its credentials support
- **Key and trust handling:** a revoked operator is still trusted, an unsigned, expired or tampered trust list passes when a signed one is required, or a key found only in an operator's own directory rises above L1
- **SSRF:** `--fetch` or `jwks_uri` fetching reaches a non-public address, follows a redirect, or exceeds its size or time caps
- **Forward-auth:** a client behind a correctly configured proxy can forge `Checklein-*` headers or make Checklein evaluate a different request from the one the app receives
- **Receipts:** an edit, gap or truncation that `verify-chain` should detect goes unnoticed
- **Privacy:** raw tokens, request bodies or user identifiers appear in receipts or response headers
- **Availability:** a small number of requests crashes, hangs or exhausts the memory of `serve`
- **Supply chain:** the release workflow, published binaries or Docker image, or a vulnerable dependency that is reachable from Checklein
- **Shipped examples:** a config in `deploy/` that is unsafe when used as documented

## Out of scope

- Limitations already listed under [Known gaps](README.md#known-gaps), unless you can show a worse impact than described there. Ideas for closing them are welcome as ordinary issues.
- Deployments that expose `checklein serve` to anything but the proxy. Forwarding headers are trusted by design (see [`deploy/README.md`](deploy/README.md)).
- Trusting the public test keys in `examples/`, `vectors/` or `crates/*/tests/` in production. Their private halves are published on purpose.
- Agents that sign nothing, or that sign requests their user didn't want. See [What Checklein does not claim](README.md#what-checklein-does-not-claim).
- Someone who already holds the receipt-signing key, a trust-list publisher key or an operator's private key
- Flooding with large traffic volumes
- Flaws in the underlying specifications or in other products. Please report those to their owners, but do tell us if Checklein should defend against them.

Not sure whether something is in scope? Report it privately anyway.
