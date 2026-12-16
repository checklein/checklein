## What and why

<!-- What this changes, and the problem it solves. Link the issue: "Closes #123". -->

## Checks

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --all`
- [ ] `checklein conformance vectors/web-bot-auth` and `vectors/mcp-oauth`
- [ ] Tests (and conformance vectors, if verification behavior changes) cover the change
- [ ] Docs and a line under `[Unreleased]` in `CHANGELOG.md`, if users would notice the change
- [ ] Commits are signed off (`git commit -s`)
