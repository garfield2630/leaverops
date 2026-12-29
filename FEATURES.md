# Features

Status as of v0.1.1 (2026-12-29). "Implemented" means shipped in this repo
and covered by the test suite or a documented manual check — not planned.

## Implemented
- [x] Multi-workspace tenancy with workspace isolation on every query;
      ambiguous login emails require the workspace slug
- [x] RBAC: owner / admin / operator / auditor (read-only) / viewer
- [x] Systems catalog: category, risk tier, owner team, revocation
      instructions, rotate-secrets flag; CSV import
- [x] Offboarding cases: person, department, manager, departure type,
      last working day, systems in scope
- [x] Automatic task generation in safe order: inventory → ownership
      transfer → revoke access → rotate shared secrets → revoke personal
      tokens/keys → shared logins & 2FA → asset return → knowledge
      transfer → final verification
- [x] Task owners (teams) and SLA due times by risk tier
      (critical: last day 12:00, high: last day 18:00, medium: +24h, low: +72h)
- [x] Final verification is dependency-gated: it cannot close until every
      other task is done or waived (other tasks stay parallel)
- [x] Evidence required to close critical/high tasks
- [x] Admin-only task waivers with mandatory written reason
- [x] Overdue detection and per-case risk score (0–100)
- [x] Hash-chained, tamper-evident audit log; verification via API and CLI
- [x] REST API with scoped, revocable API keys (read/write/admin)
- [x] Signed webhooks (case.created, case.completed, webhook.test)
- [x] Exports: cases CSV, per-case evidence pack JSON
- [x] Operator web console with EN/中文 language toggle; English and
      Chinese READMEs
- [x] Demo seed with simulated data only (`leaverops demo`)
- [x] Docker image + compose; zero runtime dependencies (Python stdlib + SQLite)
- [x] Security basics: PBKDF2 password hashing, hashed session/API tokens,
      HttpOnly SameSite cookies, CSRF header barrier, login rate limiting,
      security headers, request body cap

## Not implemented (explicitly)
- [ ] Automated account deletion / deprovisioning in third-party systems
      (GitHub, Google Workspace, AWS, Slack…) — v1 records and evidences
      manual revocation; connectors are a later, separately authorized phase
- [ ] SSO (OIDC/SAML), SCIM provisioning
- [ ] Email/Slack/Teams escalation reminders (webhooks exist today)
- [ ] Per-department system templates
- [ ] Onboarding (provisioning) mirror workflow
- [ ] Webhook delivery retries / dead-letter log
- [ ] Postgres backend (SQLite only today)
- [ ] Advanced audit reports, hosted service, enterprise integrations
      (commercial candidates — see COMMERCIAL.md; none built yet)

## Known limitations
- Audit chain is tamper-evident, not tamper-proof: protect the DB file and
  anchor the head hash externally (docs/DEPLOYMENT.md).
- Evidence is operator-entered text; LeaverOps proves who recorded what and
  when, not that the underlying revocation physically happened.
- Single-process SQLite deployment; sized for hundreds of cases/year.
