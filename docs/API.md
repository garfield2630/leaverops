# API Reference

Base: `/api/v1`. JSON in/out. Errors: `{"error": "..."}` with a proper HTTP
status (400 validation, 401 unauthenticated, 403 forbidden, 404 not found,
409 conflict, 429 rate limited).

## Auth
- **Humans:** `POST /login` sets an HttpOnly session cookie. If the email
  exists in multiple workspaces, include `workspace_slug` or the login is
  refused with 409 rather than guessing a tenant. Cookie-authenticated
  mutations must send header `X-LeaverOps-Request: 1`.
- **Machines:** `Authorization: Bearer lo_...` with an API key. Scopes:
  `read` (auditor-equivalent), `write` (+ operator), `admin` (+ user/key/
  webhook management and waivers). Keys are shown once at creation.

## Endpoints
| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/healthz` | public | liveness + version |
| POST | `/api/v1/bootstrap` | public, first run only | create workspace + owner, logs in |
| POST | `/api/v1/login` / `/logout` | public / session | session management |
| GET | `/api/v1/me` | read | current actor |
| GET | `/api/v1/dashboard` | read | counts, overdue, risk, audit status |
| GET/POST | `/api/v1/systems` | read / write | catalog list / create |
| POST | `/api/v1/systems/import` | write | CSV import (`text/csv` body) |
| GET/POST | `/api/v1/users` | admin | list / create users |
| GET/POST | `/api/v1/cases` | read / write | list (`?status=open`) / create (generates tasks) |
| GET | `/api/v1/cases/{id}` | read | case + tasks + progress + risk score |
| POST | `/api/v1/cases/{id}/complete` | write | 409 while tasks remain open |
| POST | `/api/v1/cases/{id}/cancel` | admin | cancel with optional reason |
| GET | `/api/v1/cases/{id}/evidence.json` | read | downloadable evidence pack |
| POST | `/api/v1/tasks/{id}/transition` | write (waive: admin) | `{status, evidence, waiver_reason}`; final verification returns 409 until all other tasks are done/waived |
| GET | `/api/v1/audit` | read | latest 100 audit entries |
| GET | `/api/v1/audit/verify` | read | hash-chain verification result |
| GET | `/api/v1/export/cases.csv` | read | all cases as CSV |
| GET/POST | `/api/v1/api-keys` | admin | list / create (key shown once) |
| DELETE | `/api/v1/api-keys/{id}` | admin | revoke |
| GET/POST | `/api/v1/webhooks` | admin | list / create (secret shown once) |
| POST | `/api/v1/webhooks/{id}/test` | admin | send a signed test delivery |

## Example: open a case from your HRIS
```bash
curl -X POST https://leaverops.example.com/api/v1/cases \
  -H "Authorization: Bearer $LEAVEROPS_KEY" \
  -H "Content-Type: application/json" \
  -d '{"person_name":"Alex Example","person_email":"alex@example.com",
       "department":"Engineering","manager":"Sam Manager",
       "departure_type":"resignation","last_day":"2026-12-31",
       "system_ids":[1,2,3]}'
```

## Webhooks
Events: `case.created`, `case.completed`, `webhook.test`. Deliveries are
`POST` JSON `{"event","sent_at","data"}` with headers `X-LeaverOps-Event` and
`X-LeaverOps-Signature: sha256=<hex>`, where the HMAC key is
`sha256(secret).hexdigest()` (the secret itself is never stored). Verify
before trusting a delivery. Delivery failures never block the operator action;
retries are on the roadmap.
