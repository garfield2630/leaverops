# Architecture

```
Browser console ─┐
                 ├─ HTTP (stdlib ThreadingHTTPServer) ─ App (routing, auth, CSRF)
HRIS / scripts ──┘        Bearer API keys                    │
                                                             ▼
                                              Store (domain logic, RBAC,
                                              task generation, SLA/risk,
                                              hash-chained audit)
                                                             │
                                                             ▼
                                              SQLite (WAL, one file)
Webhooks ── signed POST on case.created / case.completed
```

## Design choices
- **Zero runtime dependencies.** Python 3.11+ standard library only. Fewer
  supply-chain surprises for a security tool; `git clone` and run.
- **SQLite first.** Offboarding volume is low (cases, not clicks). WAL mode,
  one file to back up, trivial to move to Postgres later behind `Store`.
- **Domain logic in one auditable module** (`core.py`). HTTP is a thin shell
  (`app.py`). Tests exercise both layers without a network.
- **Order is a safety property.** Task generation encodes inventory →
  ownership transfer → removal → rotation → token revocation → verification.
  Tests pin this ordering so a refactor cannot silently break it.
- **Evidence over checkboxes.** Critical/high closure requires evidence text;
  waivers require admin + reason. Both land in the audit log.
- **Hash-chained audit.** Each entry hashes the previous entry's hash plus
  its own fields. Editing or deleting history breaks verification at that
  entry. This is tamper-*evident*, not tamper-proof: protect the DB file and
  export/anchor the head hash externally for stronger guarantees.

## Data model
`workspaces`, `users` (role, PBKDF2 hash), `sessions` (hashed tokens),
`api_keys` (hashed, scoped, revocable), `systems` (catalog), `cases`,
`tasks` (status, risk, due_at, evidence, waiver), `audit` (hash chain),
`webhooks` (secret stored as SHA-256; signing key derived from that hash).

## Security notes
- Passwords: PBKDF2-HMAC-SHA256, 240k rounds, per-user salt, min length 10.
- Session/API-key tokens: 256-bit random, stored only as SHA-256 hashes.
- Cookies: HttpOnly, SameSite=Lax. Put TLS in front (reverse proxy) in
  production; see DEPLOYMENT.md.
- Cookie-authenticated mutations require `X-LeaverOps-Request: 1` (CSRF).
- Login rate limit: 20 failures / 5 min / IP. Body cap 1 MB. Security headers
  on every response, restrictive CSP for the console.
- Every query is workspace-scoped; cross-workspace IDs return 404, not data.

## Scaling path
Single process + SQLite comfortably serves a company with hundreds of cases a
year. Beyond that: Postgres behind `Store`, stateless app replicas behind a
load balancer (sessions are DB-backed), and a job queue for webhook retries
and connector execution. None of that changes the API.
