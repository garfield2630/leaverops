# Changelog

## 0.1.1 — 2026-12-29
- Final verification can no longer close (done or waived) while other
  tasks in the case are still open, and a prerequisite task cannot be
  reopened under a closed final verification. All other tasks remain
  parallel, so urgent access removal is never blocked. (Found by
  independent acceptance testing of v0.1.0.)
- Chinese operator UI: full EN/中文 language toggle (labels, task titles,
  statuses, prompts), remembered per browser; the verification task shows
  how many open tasks block it and its buttons stay disabled until then.
- Tenant isolation hardening: a login email that exists in multiple
  workspaces now requires the workspace slug instead of guessing; admins
  can no longer create owner/admin users (owner only).
- Input validation: unknown API-key scopes and webhook events are rejected
  instead of silently dropped; duplicate/invalid system ids in a case are
  handled; completed/cancelled cases reject further complete/cancel.
- Task transitions and their audit entries now commit atomically; malformed
  requests and unexpected errors return JSON errors instead of dropping.

## 0.1.0 — 2026-12-29
First public release.
- Systems catalog with risk tiers, owner teams, CSV import
- Offboarding cases with safe-order task generation and SLA due times
- Evidence-gated closure for critical/high tasks; admin-only waivers
- Hash-chained tamper-evident audit log with verification CLI/API
- RBAC (owner/admin/operator/auditor/viewer), multi-workspace isolation
- REST API with scoped API keys, signed webhooks, CSV/JSON evidence exports
- Operator web console, Docker image/compose, zero runtime dependencies
- Apache-2.0 license (reasoning in COMMERCIAL.md); FEATURES.md,
  COMMERCIAL.md, ROADMAP.md and competitor survey for handoff
