# Competitor Survey (checked 2026-12-29)

Honest positioning: **this space is not empty.** LeaverOps is a deliberately
narrow, evidence-first tool; mature platforms exist above and beside it.
Claims below are from public project pages/comparisons found on the check
date; star counts and roadmaps change — re-verify before quoting.

## Direct / adjacent open-source projects
| Project | What it is | License | How LeaverOps differs |
|---|---|---|---|
| [OpenRevoke](https://github.com/Take-Group/openrevoke) | Self-hosted SaaS management: inventory synced from Google/GitHub/SCIM/Slack, one-step onboard/offboard via APIs, SCIM or browser sessions; early MVP, connectors mostly unverified on real accounts per its README | MIT (+ ee/ exception) | LeaverOps does no automated writes in v1; it is the checklist/evidence/audit record for manual revocation, zero-dependency, runnable in minutes |
| [dopusk](https://github.com/Nottoad/dopusk) | Self-hosted access lifecycle: request → approval → grant → expiry/revocation, access reviews, connectors (GitHub, Keycloak, Sentry), hash-chained audit | Apache-2.0 | dopusk governs ongoing access grants; LeaverOps focuses only on the leaver event: ownership transfer order, secret rotation, asset return, handover, evidence pack |
| [m365-offboarding-automator](https://github.com/realitylvn/m365-offboarding-automator) | Single-tenant Microsoft 365 offboarding runbook via Graph API | MIT | One provider, automation-first; LeaverOps is provider-agnostic and record-first |

## Mature identity governance (IGA) — the heavyweight tier
- **Evolveum midPoint** — full open-source IGA: lifecycle, roles, access
  certification, SoD, connectors; Apache-2.0/EUPL. The right choice when a
  company needs automated provisioning/deprovisioning at scale — and a much
  larger deployment/operations commitment.
- **Apache Syncope** — provisioning/synchronization-first IGA under the ASF,
  Apache-2.0, SCIM 2.0, workflow engine.
- **OpenIAM / Soffid** — converged IGA + access management with open-core /
  commercial editions; evaluate the free tier as a subset, not the whole.

## Adjacent systems companies already run
- **OrangeHRM** (GPL-3.0) — HRMS: employee records, leave, recruitment.
  Tracks the person, not their access revocation evidence.
- **Snipe-IT** (AGPL-3.0) — IT asset management: who has which laptop/licence,
  check-in/out, hosted plans sold by its maker. Covers asset return well;
  does not run the access-revocation workflow.

## Closed SaaS (context only)
Rippling, BetterCloud, Zluri, BambooHR, SailPoint and similar sell
offboarding/deprovisioning as part of larger suites. LeaverOps does not claim
feature parity; its pitch is self-hosted, auditable, and free to start.

## LeaverOps' defensible niche
1. **Evidence-first, automation-later**: safe task ordering, mandatory
   evidence, admin waivers, tamper-evident audit — usable before any
   connector authorization exists.
2. **Whole leaver, not just accounts**: ownership transfer, secret rotation,
   tokens/keys, shared logins, assets, handover, final verification in one case.
3. **Operationally trivial**: zero dependencies, one SQLite file, Docker or
   bare Python; a small team can run it the same day.
4. **Bilingual docs** (English + Chinese) for teams underserved by
   English-only IGA tooling.

## Risks this survey surfaces
- Direct competitors are shipping connectors; "checklist only" must stay a
  deliberate trust position, not become an excuse for stagnation.
- IGA suites will keep absorbing offboarding; LeaverOps must win on
  simplicity and audit quality for small/mid-size teams, or not at all.
