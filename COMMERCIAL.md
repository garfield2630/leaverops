# Commercial Boundaries & Extension Points

This document is the handoff contract between product development and
commercialization. It contains no internal business data, pricing, or
customer information.

## Principles
1. **Community edition stays complete and usable.** Core offboarding —
   catalog, cases, tasks, evidence, audit, API, exports — is never crippled
   to force an upgrade.
2. **No paid module before paid-demand evidence.** Extension points are
   reserved in the architecture; building them waits for real demand signals
   (issues, interviews, letters of intent), not speculation.
3. **No dark patterns.** No bought stars, fake reviews, invented customers,
   or guaranteed-outcome claims in any public material.

## License decision: Apache License 2.0
Chosen before first publication, while relicensing is still free.

| Option | Commercial compatibility | Trade-off |
|---|---|---|
| MIT | Anyone may use/sell/host, incl. competitors | Simplest; no express patent grant, no trademark clause — weaker in enterprise legal review |
| **Apache-2.0 (chosen)** | Same permissive commercial use, plus express patent grant with litigation termination, NOTICE/attribution rules, no trademark grant | Longer text; competitors may still host it — accepted, because revenue is planned from services, not code exclusivity |
| AGPL-3.0 | Network use triggers source disclosure; dual-licensing possible | Deters enterprise adoption and contributions; dual-license needs contributor agreements from day one |
| Source-available (BSL/ELv2) | Blocks competing hosted offers | Not open source; loses community trust and distribution |

Reasoning: LeaverOps sells trust to IT/security teams. Apache-2.0 is the
license those teams' legal reviews already accept (midPoint and Apache
Syncope, the mature IGA projects, use it), and its patent/trademark terms
protect the project name while keeping adoption friction near zero.
Commercialization therefore comes from **services and operations**, not from
restricting the code: hosted deployment, private-deployment support,
enterprise integrations, advanced audit reporting, training.

Note: this is a product decision summary, not legal advice.

## Reserved commercial extension points (not built)
- **Advanced audit reports** — scheduled compliance packs, auditor-ready
  exports, retention/legal-hold policies. Extension point: audit + evidence
  APIs already exist.
- **Enterprise integrations** — SSO (OIDC/SAML), SCIM, HRIS sync, and
  authorized deprovisioning connectors (dry-run first, per-provider).
  Extension point: scoped API keys + webhooks.
- **Hosted service** — managed multi-tenant deployment, backups, upgrades.
  Extension point: workspace isolation already enforced.
- **Private deployment support** — installation, hardening, migration,
  SLA-backed support. Extension point: Docker + deployment docs.

## Support the project
Community support/sponsorship link lives in the README "Support" section.
Sponsorship never buys influence over the security model or roadmap honesty:
features are reported as implemented only when they ship.
