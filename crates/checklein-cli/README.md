# checklein-cli

The `checklein` command: verify agent requests, run the forward-auth server, check a deployment end to end, run conformance vectors, sign and verify trust lists, and audit receipt chains.

```bash
cargo install checklein-cli
checklein serve --listen 127.0.0.1:8787 --trust-list trust-list.json
checklein selftest --serve http://127.0.0.1:8787
```

A Docker image is published as `ghcr.io/checklein/checklein`. Deployment guides: [`deploy/README.md`](https://github.com/checklein/checklein/blob/main/deploy/README.md).

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
