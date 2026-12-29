# LeaverOps

**Open-source employee offboarding & access-revocation operations for IT, HR and security teams.**

When someone leaves, removing them from one system is the easy part. The hard
part is proving — to your auditor, your insurer, or yourself at 2 a.m. — that
*every* account was closed, *every* shared secret they saw was rotated, *every*
asset came back, and nothing was closed in an order that locked the company
out of its own repos, domains or billing accounts.

LeaverOps turns that into one auditable workflow:

1. **Catalog** every system a person can reach (identity, code, cloud, SaaS,
   finance, VPN, password manager…), with a risk tier and an owning team.
2. **Open a case** for the leaver. LeaverOps generates the task list in a safe
   order: inventory → transfer ownership → remove access → rotate shared
   secrets → revoke personal tokens/keys → shared logins & 2FA → asset return
   → knowledge transfer → final verification.
3. **Close tasks with evidence.** Critical/high tasks cannot be closed without
   evidence (ticket link, who verified). Waiving a task requires an admin and
   a written reason. Final verification is dependency-gated: it cannot close
   until every other task is done or waived — all other tasks stay parallel,
   so urgent access removal is never blocked.
4. **Watch the risk.** Every task has an SLA due time by risk tier. Overdue
   work turns red, and each case carries a 0–100 risk score.
5. **Prove it later.** Every action lands in a hash-chained, tamper-evident
   audit log. Export a per-case evidence pack (JSON) or all cases (CSV) for
   your next SOC 2 / ISO 27001 review.

> 中文说明：[README.zh-CN.md](README.zh-CN.md)

![LeaverOps dashboard with simulated demo data](docs/assets/dashboard.png)

*Operator console with simulated demo data: open cases, overdue critical tasks, systems catalog, audit-chain status.*

## Why not a spreadsheet?

Spreadsheets don't enforce order, don't require evidence, don't escalate
overdue critical tasks, don't separate who may waive from who may close, and
can be edited after the fact without a trace. LeaverOps does all five — and
self-hosts in one container with zero runtime dependencies.

## Quick start

Requires Python 3.11+. No packages to install.

```bash
git clone https://github.com/garfield2630/leaverops.git
cd leaverops
PYTHONPATH=src python3 -m leaverops demo          # seed demo data (local only)
PYTHONPATH=src python3 -m leaverops serve         # http://127.0.0.1:8080
```

Demo login: `demo@leaverops.local` / `demo-password-change-me`
(**public knowledge — never expose a demo database to a network**).

For a real deployment, skip `demo`, start `serve`, and create your workspace
and owner account on first visit. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

Docker:

```bash
docker compose up -d
# http://127.0.0.1:8080 — data persists in the leaverops-data volume
```

## Features (v0.1.1)

- **Multi-workspace tenancy** with strict workspace isolation on every query
- **RBAC**: `owner` / `admin` / `operator` / `auditor` (read-only) / `viewer`
- **Systems catalog** with risk tiers, owner teams, revocation instructions,
  "rotate shared secrets" flag, and CSV import
- **Case generation** with the safe task ordering described above
- **Evidence-gated closure** for critical/high tasks; **admin-only waivers**
  with mandatory reasons
- **SLA due times** by risk (critical: last day 12:00, high: last day 18:00,
  medium: +24h, low: +72h), overdue detection, per-case risk score
- **Hash-chained audit log** — `GET /api/v1/audit/verify` or
  `leaverops verify-audit` detects any edited history
- **REST API** with scoped API keys (`read` / `write` / `admin`), shown once,
  stored hashed, revocable — see [docs/API.md](docs/API.md)
- **Signed webhooks** (`case.created`, `case.completed`, `webhook.test`)
- **Exports**: cases CSV, per-case evidence pack JSON
- **Security basics done properly**: PBKDF2 password hashing, hashed session
  and API-key tokens, HttpOnly/SameSite cookies, CSRF header barrier, login
  rate limiting, security headers, 1 MB body cap
- **Bilingual operator console** (English / 中文 toggle, remembered per browser)
- **Zero dependencies**: Python standard library + SQLite (WAL). One file to
  back up.

## What v0.1 deliberately does not do

LeaverOps v0.1 does **not** automatically delete accounts in GitHub, Google
Workspace, AWS, etc. Automated deprovisioning without the right enterprise
authorization is dangerous, and every provider's API differs. v0.1 is the
system of record — catalog, tasks, evidence, audit — that connectors will plug
into. Planned connectors and the reasoning are in
[ROADMAP.md](ROADMAP.md).

## Documentation

- [Product requirements](docs/PRD.md) — personas, workflows, enterprise requirements
- [Architecture](docs/ARCHITECTURE.md) — components, data model, security design
- [API reference](docs/API.md)
- [Deployment](docs/DEPLOYMENT.md) — Docker, reverse proxy, backups, hardening
- [Roadmap](ROADMAP.md) · [Features](FEATURES.md) · [Commercial boundaries](COMMERCIAL.md) · [Competitor survey](docs/COMPETITORS.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE) and the reasoning in [COMMERCIAL.md](COMMERCIAL.md). Use it, self-host it, build on it.

## Support

If LeaverOps saves your team from a spreadsheet-and-prayers offboarding,
consider supporting its development: https://afdian.com/a/xiaolvgongjupu

Support is voluntary and buys no roadmap influence — it simply keeps
maintenance time funded. The community edition remains fully usable either way.
