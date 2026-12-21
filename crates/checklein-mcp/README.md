# checklein-mcp

The MCP OAuth adapter for Checklein: verifies OAuth 2.1 JWT access tokens the way the MCP authorization spec expects a resource server to.

Checks: the issuer is configured; the signature uses an asymmetric algorithm (no `none`, no HMAC); no unknown critical header extensions; `typ` is `at+jwt` (RFC 9068) unless the issuer opts into `JWT`; `aud` contains this resource (RFC 8707); `exp` is required, `nbf` and `iat` honored; delegation chains (RFC 8693 `act`) are depth-bounded. A user token is assurance L3; a client-credentials token is L2. Subjects are pseudonymized with a keyed hash and never leave the adapter.

Not yet: opaque tokens (introspection) and sender-constrained tokens (DPoP, mTLS), which are rejected rather than accepted unbound.

Conformance vectors live in the repository under [`vectors/mcp-oauth/`](https://github.com/checklein/checklein/tree/main/vectors/mcp-oauth).

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
