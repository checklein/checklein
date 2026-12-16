# Contributing to Checklein

Thanks for helping. A few ground rules keep the verifier trustworthy.

Found a vulnerability? Don't open an issue or pull request for it; follow [SECURITY.md](SECURITY.md) instead.

## Developer Certificate of Origin

Checklein uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/) instead of a CLA. Sign off every commit:

```bash
git commit -s
```

This adds a `Signed-off-by:` line certifying that you wrote the change, or otherwise have the right to submit it under Apache-2.0.

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all
cargo run -q -p checklein-cli -- conformance vectors/web-bot-auth
cargo run -q -p checklein-cli -- conformance vectors/mcp-oauth
```

If you add or update a dependency, also check it against [`deny.toml`](deny.toml) (known vulnerabilities, licenses, sources):

```bash
cargo install cargo-deny --locked
cargo deny check
```

The same check runs in CI. An advisory published today can make it fail on a pull request that changed no dependencies; that is not yours to fix, so say so in the pull request and the maintainers will take it.

## Rules for verifier code

- **No new credential formats.** Checklein implements public specs; it does not invent identity tokens.
- **Implement from public specs only.** Do not copy code published under proprietary terms (for example Visa's Trusted Agent Protocol repository).
- **Fail closed.** Unsupported components or parameters are rejected, never silently ignored.
- **Every behavior change ships with a conformance vector**, valid and invalid cases both.
- **No raw identifiers in receipts.** Digests, thumbprints and keyed hashes only.
