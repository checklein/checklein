# checklein-webbotauth

The Web Bot Auth adapter for Checklein (draft-ietf-webbotauth-httpsig-protocol): verifies a signed agent request and reports which operator signed it.

- Accepts the draft's dictionary `Signature-Agent` form and Cloudflare's earlier string form (with a warning).
- Requires `@authority` or `@target-uri` to be covered, so a signature is bound to the host.
- Replay protection on by default: each verified signature is remembered until it expires.

Conformance vectors live in the repository under [`vectors/web-bot-auth/`](https://github.com/checklein/checklein/tree/main/vectors/web-bot-auth).

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
