# Contributing

Thanks for helping make offboarding provable.

## Ground rules
- **Zero runtime dependencies** is a feature. A PR adding one needs a strong
  justification and maintainer agreement first.
- **Task ordering is a safety property** (inventory → ownership transfer →
  removal → rotation → token revocation → verification). Changes need tests
  and a written rationale.
- Security-sensitive changes (auth, RBAC, audit, waivers) need tests covering
  the denial path, not just the happy path.

## Dev setup
```bash
git clone <your-fork>
cd leaverops
PYTHONPATH=src python3 -m leaverops demo --db /tmp/demo.db
PYTHONPATH=src python3 -m leaverops serve --db /tmp/demo.db
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Pull requests
Small, focused, with tests. Describe the offboarding pain it solves, not just
the code change. Docs live in `docs/`; update them in the same PR.
