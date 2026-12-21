# checklein-fetch

Live key-directory fetching for Checklein. `FetchingResolver` wraps any `KeyResolver`: when a key is unknown, it fetches the operator's `/.well-known/http-message-signatures-directory`, caches it and looks the key up there. Keys found this way cap at assurance L1, since a self-hosted directory can't buy trust.

SSRF guards: HTTPS only; private, loopback, link-local, CGNAT, multicast, documentation and reserved addresses are refused at connect time (so DNS rebinding can't slip through); no proxies, no redirects; size and time caps; failures cached briefly.

Part of [Checklein](https://github.com/checklein/checklein), an open-source verifier for AI agent traffic. Apache-2.0. Early: run it in shadow mode (observe and label, don't block) before relying on it. Report vulnerabilities privately, as described in [`SECURITY.md`](https://github.com/checklein/checklein/blob/main/SECURITY.md).
