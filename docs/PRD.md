# Product Requirements — LeaverOps

## Problem
When an employee or contractor leaves, their access lives in dozens of places:
identity provider, code hosts, cloud consoles, SaaS seats, VPN certificates,
shared passwords, API tokens they created, deploy keys, domains registered to
their email, billing contacts. Companies typically track this in a spreadsheet
or a chat thread. Failure modes, in order of damage:

1. **Lockout** — access removed before ownership transfer; the company loses
   admin control of its own repo/domain/billing account.
2. **Leak** — shared secrets rotated before removal, so the leaver sees the
   new secret; or never rotated at all.
3. **Ghost access** — personal tokens, deploy keys and OAuth grants survive
   seat removal because they are tied to the person or the repo, not the seat.
4. **No proof** — months later, an auditor asks who closed what, when, and on
   what evidence. Nobody can answer.

## Personas
- **IT admin (operator)** — runs cases day to day, closes tasks with evidence.
- **HR (operator/viewer)** — opens cases at resignation/termination, tracks
  asset return and handover.
- **Security / compliance (auditor)** — read-only; verifies the audit chain,
  exports evidence packs.
- **Engineering manager (viewer)** — sees risk and overdue work for their team.
- **Workspace owner/admin** — manages users, API keys, webhooks; approves waivers.

## Core workflow
1. Admin builds the systems catalog once (name, category, risk, owner team,
   revocation instructions, rotate-secrets flag). CSV import supported.
2. HR/IT opens a case: person, department, manager, departure type, last day,
   systems they can access.
3. System generates ordered tasks (inventory → ownership transfer → revoke
   access → rotate shared secrets → revoke tokens/keys → shared logins & 2FA
   → asset return → handover → final verification) with SLA due times by risk.
4. Operators close tasks; critical/high require evidence. Admins may waive
   with a written reason. Overdue tasks surface on the dashboard with a
   per-case risk score.
5. Case completes only when every task is done or waived. Evidence pack and
   audit chain are exportable/verifiable at any time.

## Enterprise requirements
| Area | Requirement | v0.1 |
|---|---|---|
| Tenancy | Workspace isolation on every record and query | ✅ |
| Access control | RBAC incl. read-only auditor; admin-only waivers/user/key management | ✅ |
| Audit | Append-only, hash-chained, tamper-evident; verification endpoint + CLI | ✅ |
| Evidence | Mandatory for critical/high closure; per-case evidence pack export | ✅ |
| SLA | Due times by risk tier; overdue detection; risk score | ✅ |
| Integration | REST API, scoped revocable API keys, signed webhooks, CSV import/export | ✅ |
| Deployment | Self-hosted, Docker, single-file DB backup, zero runtime deps | ✅ |
| Security | PBKDF2 passwords, hashed tokens, CSRF barrier, login rate limit, security headers | ✅ |
| SSO / SCIM | SAML/OIDC, SCIM provisioning | Roadmap |
| Connectors | Automated deprovisioning (GitHub, Google, Slack, AWS…) | Roadmap |
| Notifications | Email/Slack/Teams escalation for overdue critical tasks | Roadmap (webhooks today) |
| Retention | Configurable audit/data retention, legal hold | Roadmap |

## Non-goals (v0.1)
- Payroll, benefits, final-pay calculation (HRIS territory).
- Automated account deletion in third-party systems (connector phase, with
  per-provider authorization and dry-run).
- Employee monitoring of any kind. LeaverOps records operator actions, not
  leaver behavior.

## Success metrics (for adopters, not promises)
- % cases completed by last day; median hours to close critical tasks;
  overdue-critical count trending to zero; audit verification passing in
  every review.
