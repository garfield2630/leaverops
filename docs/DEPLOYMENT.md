# Deployment

## Docker (recommended)
```bash
docker compose up -d
```
Data persists in the `leaverops-data` volume (`/data/leaverops.db`). The
container binds `0.0.0.0:8080` inside the compose network and publishes
`127.0.0.1:8080` on the host by default — put your reverse proxy in front.

## Bare Python
```bash
PYTHONPATH=src LEAVEROPS_DB=/var/lib/leaverops/leaverops.db \
  python3 -m leaverops serve --host 127.0.0.1 --port 8080
```
Run it under systemd/your process manager. Environment: `LEAVEROPS_HOST`,
`LEAVEROPS_PORT`, `LEAVEROPS_DB`.

## Production checklist
- [ ] **TLS in front** (Caddy/Nginx/Traefik). Session cookies assume a secure
      transport in production; do not expose plain HTTP beyond localhost.
- [ ] **No demo data.** Never run `leaverops demo` on a reachable instance;
      demo credentials are public.
- [ ] **Backups:** copy the SQLite file (WAL: use `sqlite3 .backup` or stop
      the app for a clean copy). Test a restore.
- [ ] **Anchor the audit head:** periodically record
      `GET /api/v1/audit/verify`'s `head` hash somewhere the DB admin cannot
      rewrite (ticket system, signed email, object storage with lock).
- [ ] **Least privilege:** operators get `operator`, compliance gets
      `auditor`, API keys get the narrowest scope that works.
- [ ] **Updates:** pull, run the test suite, restart. DB schema is created
      idempotently at startup; take a backup before upgrading.

## Sizing
A single small VM (1 vCPU / 512 MB) is plenty for hundreds of cases a year.
SQLite is the bottleneck only at write volumes offboarding never reaches.
