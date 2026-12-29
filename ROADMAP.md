# Roadmap

## v0.1.x (current: v0.1.1)
Catalog, cases with safe-order task generation, evidence-gated closure,
admin waivers, SLA/risk, hash-chained audit, RBAC, API keys, signed webhooks,
CSV import/export, evidence packs, Docker, zero dependencies.

## Next
- **Escalations:** email/Slack/Teams reminders for overdue critical/high
  tasks; daily digest per owner team.
- **Templates:** per-department/per-role system bundles ("Engineering",
  "Finance") so cases start from the right catalog subset.
- **Onboarding mirror:** the same engine run in reverse (provisioning
  checklist with evidence), sharing the catalog.
- **Webhook retries** with delivery log and dead-letter view.
- **Postgres option** behind the same `Store` interface.

## Connectors (automated deprovisioning)
Each connector ships only with: provider authorization flow, dry-run mode
that shows exactly what would change, per-action audit entries, and a manual
fallback task when the API cannot do it.
Order by demand: GitHub → Google Workspace → Slack → Microsoft 365 → AWS IAM.
Until a connector exists, the task + instructions + evidence flow is the
supported path — deliberately.

## Enterprise
- OIDC/SAML SSO, SCIM user provisioning
- Audit retention policies and legal hold
- External audit-head anchoring (signed checkpoints)
- Multi-region / HA deployment guide

## Explicit non-goals
Payroll/benefits, employee monitoring, password vaulting (integrate with your
password manager; never become one).
