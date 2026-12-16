# Governance

Checklein aims to be neutral infrastructure: a verifier that sites, API providers and merchants can run without depending on any one agent operator, network or vendor. Its governance is set up to stay that way as it grows.

## Today

- **Maintainers** are listed in [MAINTAINERS.md](MAINTAINERS.md). They review and merge pull requests, cut releases, and own the roadmap.
- **Decisions** are made in the open, in issues, discussions and pull requests. Larger changes (a new credential scheme, a format change, a breaking change) start as an issue or discussion so others can weigh in before code is written.
- **The roadmap** lives in [ROADMAP.md](ROADMAP.md). Anyone can propose changes to it through a pull request.
- **Formats are public.** The verdict schema, receipt and checkpoint formats, trust-list format and conformance vectors are part of the project, and change only through the same open process.

## Daily automated contributions

Small changes from the roadmap are prepared daily by an automated assistant and opened as pull requests from `daily/` branches. They get the same review as any contribution, and a maintainer merges them or not. The assistant never merges, releases, or replies to the community on the maintainers' behalf, and it leaves issues marked for contributors to them. See "Contributors first" in [ROADMAP.md](ROADMAP.md).

## Becoming a maintainer

Contributors with a record of reviewed, merged work (adapters, conformance vectors, integrations, security fixes, documentation) can be nominated by any maintainer. The project wants maintainers from several organizations: no single company should be able to steer a verifier everyone relies on.

## Toward a foundation

Once maintainers from at least two outside organizations are active, the plan is to move Checklein to a neutral foundation (the Linux Foundation's Agentic AI Foundation is the first candidate), with the code staying Apache-2.0 and contributions under the Developer Certificate of Origin.

## Licensing

Apache-2.0 for all code, formats and test vectors. Contributions are accepted under the [Developer Certificate of Origin](CONTRIBUTING.md); there is no contributor license agreement, so the project can't be relicensed by any single party.
