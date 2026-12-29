# Security Policy

LeaverOps handles sensitive operational data (who had access to what). We take
reports seriously.

## Reporting
Please do **not** open a public issue for a vulnerability. Use GitHub's
private vulnerability reporting on this repository (Security tab → Report a
vulnerability), or contact the maintainers through the repository owner.
Include: affected version/commit, reproduction steps, and impact.

## Scope notes
- Demo credentials (`demo@leaverops.local`) are public by design; running a
  demo database on a reachable network is a deployment error, documented in
  the README and DEPLOYMENT.md, not a vulnerability.
- The audit log is tamper-evident, not tamper-proof. Protect the database
  file and anchor the audit head hash externally (see DEPLOYMENT.md).
- Supported versions: latest release on `main`.
