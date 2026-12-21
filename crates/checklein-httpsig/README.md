# checklein-httpsig

RFC 9421 HTTP Message Signatures for Checklein: parsing `Signature` and `Signature-Input`, building the signature base, and verifying Ed25519 signatures. Profile-agnostic: the Web Bot Auth adapter builds on it.

Supported derived components: `@method`, `@authority`, `@scheme`, `@target-uri`, `@request-target`, `@path`, `@query`, plus header components and dictionary members (`key`). Not yet supported, and rejected rather than ignored: `@query-param`, `@status`, and the `sf`, `bs`, `req` and `tr` parameters.

Verified against RFC 9421 Appendix B.2.6.

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
