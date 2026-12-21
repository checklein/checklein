# checklein-core

The scheme-independent half of the Checklein verifier.

A request flows through `Checklein::verify`: scheme adapters (`SchemeAdapter`) produce findings, which are merged into one `AgentContext` with an assurance level (L0 to L4). A `Policy` turns that into a `Decision` (`allow`, `rate_limit`, `challenge`, `pass`, `deny`), and a `ReceiptChain` records a signed, hash-chained receipt you can audit later.

Also here: key resolution (pinned keys, trust lists, revocation), signed trust lists, replay guards, receipt checkpoints and an injectable clock so verdicts are replayable.

Adapters live in their own crates: [`checklein-webbotauth`](https://crates.io/crates/checklein-webbotauth) and [`checklein-mcp`](https://crates.io/crates/checklein-mcp).

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
