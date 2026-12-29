"""Core domain logic for LeaverOps.

Zero-dependency, SQLite-backed. Everything an enterprise reviewer asks about
lives here in plain sight: tenant isolation, RBAC, evidence-gated task
closure, admin-only waivers, SLA/risk computation and a hash-chained,
tamper-evident audit log.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROLES = ("owner", "admin", "operator", "auditor", "viewer")
RISKS = ("critical", "high", "medium", "low")
RISK_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1}
# Hours after the last working day (18:00 local-naive, stored as UTC-naive ISO)
# by which a task of each risk tier must be closed.
RISK_DUE_HOURS = {"critical": -6, "high": 0, "medium": 24, "low": 72}
TASK_STATUSES = ("pending", "in_progress", "blocked", "done", "waived")
DEPARTURE_TYPES = ("resignation", "termination", "contract_end", "transfer", "retirement", "other")

# role -> allowed actions
PERMISSIONS = {
    "owner": {"read", "write", "admin"},
    "admin": {"read", "write", "admin"},
    "operator": {"read", "write"},
    "auditor": {"read"},
    "viewer": {"read"},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS workspaces(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
  email TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
  password_hash TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, UNIQUE(workspace_id, email));
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS systems(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'saas', risk TEXT NOT NULL DEFAULT 'medium',
  owner_team TEXT NOT NULL DEFAULT 'IT', instructions TEXT NOT NULL DEFAULT '',
  rotate_secrets INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, UNIQUE(workspace_id, name));
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, person_name TEXT NOT NULL,
  person_email TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '',
  manager TEXT NOT NULL DEFAULT '', departure_type TEXT NOT NULL DEFAULT 'resignation',
  last_day TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, completed_at TEXT);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL,
  case_id INTEGER NOT NULL REFERENCES cases(id), system_id INTEGER,
  title TEXT NOT NULL, kind TEXT NOT NULL, risk TEXT NOT NULL,
  owner_team TEXT NOT NULL DEFAULT 'IT', status TEXT NOT NULL DEFAULT 'pending',
  due_at TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '',
  waiver_reason TEXT NOT NULL DEFAULT '', completed_by TEXT NOT NULL DEFAULT '',
  completed_at TEXT, sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, entity TEXT NOT NULL, entity_id TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}', prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webhooks(
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, url TEXT NOT NULL,
  secret_hash TEXT NOT NULL, events TEXT NOT NULL DEFAULT 'case.created,case.completed',
  active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tasks_case ON tasks(case_id, sort_order);
CREATE INDEX IF NOT EXISTS idx_tasks_ws_status ON tasks(workspace_id, status, due_at);
CREATE INDEX IF NOT EXISTS idx_cases_ws ON cases(workspace_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_ws ON audit(workspace_id, id);
"""


class DomainError(ValueError):
    """A validation or permission error safe to show to the caller."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "workspace"


def hash_password(password: str) -> str:
    if len(password) < 10:
        raise DomainError("password must be at least 10 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240_000)
    return f"pbkdf2-sha256$240000${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    """Thread-safe SQLite store. One instance per process is enough."""

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    # -- low level ---------------------------------------------------------
    def _execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        with self._lock:
            row = self.conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    # -- audit -------------------------------------------------------------
    def audit(self, workspace_id: int, actor: str, action: str, entity: str,
              entity_id, detail: dict | None = None,
              commit: bool = True) -> dict:
        detail_json = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
        created = now_iso()
        with self._lock:
            last = self.conn.execute(
                "SELECT hash FROM audit WHERE workspace_id=? ORDER BY id DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
            prev = last["hash"] if last else "GENESIS"
            payload = "|".join([prev, str(workspace_id), actor, action, entity,
                                str(entity_id), detail_json, created])
            digest = hashlib.sha256(payload.encode()).hexdigest()
            cur = self.conn.execute(
                "INSERT INTO audit(workspace_id,actor,action,entity,entity_id,detail,"
                "prev_hash,hash,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (workspace_id, actor, action, entity, str(entity_id), detail_json,
                 prev, digest, created),
            )
            if commit:
                self.conn.commit()
            return {"id": cur.lastrowid, "hash": digest, "prev_hash": prev,
                    "created_at": created}

    def verify_audit(self, workspace_id: int) -> dict:
        rows = self._all(
            "SELECT * FROM audit WHERE workspace_id=? ORDER BY id", (workspace_id,))
        prev = "GENESIS"
        for row in rows:
            payload = "|".join([prev, str(workspace_id), row["actor"], row["action"],
                                row["entity"], row["entity_id"], row["detail"],
                                row["created_at"]])
            expected = hashlib.sha256(payload.encode()).hexdigest()
            if row["prev_hash"] != prev or not hmac.compare_digest(expected, row["hash"]):
                return {"ok": False, "entries": len(rows), "broken_at": row["id"]}
            prev = row["hash"]
        return {"ok": True, "entries": len(rows), "head": prev}

    def list_audit(self, workspace_id: int, limit: int = 100) -> list[dict]:
        rows = self._all(
            "SELECT * FROM audit WHERE workspace_id=? ORDER BY id DESC LIMIT ?",
            (workspace_id, max(1, min(limit, 500))))
        for row in rows:
            try:
                row["detail"] = json.loads(row["detail"] or "{}")
            except (ValueError, TypeError):
                # Tampered/corrupt detail must not break the audit view;
                # verify_audit() is what reports the broken chain.
                row["detail"] = {"_unparseable": True}
        return rows

    # -- workspaces / users / auth ----------------------------------------
    def has_users(self) -> bool:
        return self._one("SELECT COUNT(*) AS n FROM users")["n"] > 0

    def bootstrap(self, workspace_name: str, email: str, name: str,
                  password: str) -> dict:
        if self.has_users():
            raise DomainError("already bootstrapped; log in instead", 409)
        email = email.strip().lower()
        if "@" not in email:
            raise DomainError("a valid email is required")
        slug = _slugify(workspace_name)
        cur = self._execute(
            "INSERT INTO workspaces(name,slug,created_at) VALUES(?,?,?)",
            (workspace_name.strip(), slug, now_iso()))
        workspace_id = cur.lastrowid
        cur = self._execute(
            "INSERT INTO users(workspace_id,email,name,role,password_hash,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (workspace_id, email, name.strip(), "owner",
             hash_password(password), now_iso()))
        user = self.get_user(cur.lastrowid)
        self.audit(workspace_id, email, "workspace.bootstrap", "workspace",
                   workspace_id, {"name": workspace_name})
        return user

    def create_user(self, actor: dict, email: str, name: str, role: str,
                    password: str) -> dict:
        self.require(actor, "admin")
        if role not in ROLES:
            raise DomainError(f"role must be one of {', '.join(ROLES)}")
        if role in ("owner", "admin") and actor.get("role") != "owner":
            raise DomainError(
                "only the workspace owner can create owner/admin users", 403)
        email = email.strip().lower()
        if "@" not in email:
            raise DomainError("a valid email is required")
        try:
            cur = self._execute(
                "INSERT INTO users(workspace_id,email,name,role,password_hash,created_at)"
                " VALUES(?,?,?,?,?,?)",
                (actor["workspace_id"], email, name.strip(), role,
                 hash_password(password), now_iso()))
        except sqlite3.IntegrityError:
            raise DomainError("a user with that email already exists", 409) from None
        self.audit(actor["workspace_id"], actor["email"], "user.create", "user",
                   cur.lastrowid, {"email": email, "role": role})
        return self.get_user(cur.lastrowid)

    def get_user(self, user_id: int) -> dict | None:
        user = self._one(
            "SELECT u.*, w.slug AS workspace_slug, w.name AS workspace_name"
            " FROM users u JOIN workspaces w ON w.id=u.workspace_id"
            " WHERE u.id=?", (user_id,))
        if user:
            user.pop("password_hash", None)
        return user

    def list_users(self, workspace_id: int) -> list[dict]:
        rows = self._all(
            "SELECT id,workspace_id,email,name,role,disabled,created_at FROM users"
            " WHERE workspace_id=? ORDER BY id", (workspace_id,))
        return rows

    def authenticate(self, email: str, password: str,
                     workspace_slug: str = "") -> dict | None:
        """Log in by email (+ workspace slug when the email exists in more
        than one workspace, so a login can never land in the wrong tenant)."""
        sql = ("SELECT u.*, w.slug AS workspace_slug, w.name AS workspace_name"
               " FROM users u JOIN workspaces w ON w.id=u.workspace_id"
               " WHERE u.email=? AND u.disabled=0")
        params: list = [email.strip().lower()]
        if workspace_slug.strip():
            sql += " AND w.slug=?"
            params.append(workspace_slug.strip().lower())
        matches = [u for u in self._all(sql, tuple(params))
                   if verify_password(password, u["password_hash"])]
        if len(matches) > 1:
            raise DomainError(
                "this email exists in multiple workspaces; "
                "specify workspace_slug to log in", 409)
        if not matches:
            return None
        user = matches[0]
        user.pop("password_hash", None)
        return user

    def create_session(self, user_id: int, days: int = 14) -> str:
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(days=days)).replace(
            microsecond=0).isoformat()
        self._execute(
            "INSERT INTO sessions(token_hash,user_id,expires_at,created_at)"
            " VALUES(?,?,?,?)",
            (_token_hash(token), user_id, expires, now_iso()))
        return token

    def user_for_session(self, token: str) -> dict | None:
        if not token:
            return None
        row = self._one(
            "SELECT u.*, w.slug AS workspace_slug, w.name AS workspace_name"
            " FROM sessions s JOIN users u ON u.id=s.user_id"
            " JOIN workspaces w ON w.id=u.workspace_id"
            " WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0",
            (_token_hash(token), now_iso()))
        if row:
            row.pop("password_hash", None)
        return row

    def delete_session(self, token: str) -> None:
        self._execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))

    # -- API keys ----------------------------------------------------------
    def create_api_key(self, actor: dict, name: str, scopes: list[str]) -> dict:
        self.require(actor, "admin")
        if not isinstance(scopes, list) or not scopes:
            raise DomainError("scopes must be a non-empty list")
        unknown = [s for s in scopes if s not in ("read", "write", "admin")]
        if unknown:
            raise DomainError(f"unknown API key scope(s): {', '.join(map(str, unknown))}")
        scopes = list(dict.fromkeys(scopes))
        raw = "lo_" + secrets.token_urlsafe(32)
        cur = self._execute(
            "INSERT INTO api_keys(workspace_id,name,key_hash,scopes,created_by,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (actor["workspace_id"], name.strip() or "api-key", _token_hash(raw),
             ",".join(scopes), actor["email"], now_iso()))
        self.audit(actor["workspace_id"], actor["email"], "api_key.create",
                   "api_key", cur.lastrowid, {"name": name, "scopes": scopes})
        return {"id": cur.lastrowid, "name": name, "scopes": scopes, "key": raw,
                "note": "shown once; store it in your secret manager"}

    def actor_for_api_key(self, raw: str) -> dict | None:
        if not raw:
            return None
        row = self._one(
            "SELECT * FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
            (_token_hash(raw),))
        if not row:
            return None
        scopes = set(row["scopes"].split(","))
        role = "admin" if "admin" in scopes else (
            "operator" if "write" in scopes else "auditor")
        return {"id": None, "workspace_id": row["workspace_id"],
                "email": f"api-key:{row['name']}", "name": row["name"],
                "role": role, "via_api_key": True}

    def list_api_keys(self, workspace_id: int) -> list[dict]:
        return self._all(
            "SELECT id,name,scopes,created_by,created_at,revoked_at FROM api_keys"
            " WHERE workspace_id=? ORDER BY id", (workspace_id,))

    def revoke_api_key(self, actor: dict, key_id: int) -> None:
        self.require(actor, "admin")
        cur = self._execute(
            "UPDATE api_keys SET revoked_at=? WHERE id=? AND workspace_id=?"
            " AND revoked_at IS NULL",
            (now_iso(), key_id, actor["workspace_id"]))
        if cur.rowcount == 0:
            raise DomainError("api key not found or already revoked", 404)
        self.audit(actor["workspace_id"], actor["email"], "api_key.revoke",
                   "api_key", key_id, {})

    @staticmethod
    def require(actor: dict | None, action: str) -> dict:
        if not actor:
            raise DomainError("authentication required", 401)
        if action not in PERMISSIONS.get(actor.get("role", ""), set()):
            raise DomainError(
                f"role '{actor.get('role')}' cannot perform '{action}'", 403)
        return actor

    # -- systems catalog ---------------------------------------------------
    def create_system(self, actor: dict, data: dict) -> dict:
        self.require(actor, "write")
        name = (data.get("name") or "").strip()
        risk = data.get("risk") or "medium"
        if not name:
            raise DomainError("system name is required")
        if risk not in RISKS:
            raise DomainError(f"risk must be one of {', '.join(RISKS)}")
        try:
            cur = self._execute(
                "INSERT INTO systems(workspace_id,name,category,risk,owner_team,"
                "instructions,rotate_secrets,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (actor["workspace_id"], name, (data.get("category") or "saas").strip(),
                 risk, (data.get("owner_team") or "IT").strip(),
                 (data.get("instructions") or "").strip(),
                 1 if data.get("rotate_secrets") else 0, now_iso()))
        except sqlite3.IntegrityError:
            raise DomainError("a system with that name already exists", 409) from None
        self.audit(actor["workspace_id"], actor["email"], "system.create",
                   "system", cur.lastrowid, {"name": name, "risk": risk})
        return self.get_system(actor["workspace_id"], cur.lastrowid)

    def get_system(self, workspace_id: int, system_id: int) -> dict | None:
        return self._one(
            "SELECT * FROM systems WHERE id=? AND workspace_id=?",
            (system_id, workspace_id))

    def list_systems(self, workspace_id: int) -> list[dict]:
        return self._all(
            "SELECT * FROM systems WHERE workspace_id=? AND active=1"
            " ORDER BY CASE risk WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 ELSE 3 END, name", (workspace_id,))

    def import_systems_csv(self, actor: dict, rows: list[dict]) -> dict:
        created, skipped = 0, []
        for row in rows:
            try:
                self.create_system(actor, {
                    "name": row.get("name", ""), "category": row.get("category", "saas"),
                    "risk": (row.get("risk") or "medium").strip().lower(),
                    "owner_team": row.get("owner_team", "IT"),
                    "instructions": row.get("instructions", ""),
                    "rotate_secrets": str(row.get("rotate_secrets", "")).lower()
                    in ("1", "true", "yes", "y"),
                })
                created += 1
            except DomainError as exc:
                skipped.append({"name": row.get("name", ""), "reason": str(exc)})
        return {"created": created, "skipped": skipped}

    # -- cases & tasks -----------------------------------------------------
    @staticmethod
    def _due_at(last_day: str, risk: str) -> str:
        try:
            base = datetime.fromisoformat(last_day).replace(hour=18, minute=0)
        except ValueError:
            raise DomainError("last_day must be an ISO date, e.g. 2026-12-31") from None
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
        return (base + timedelta(hours=RISK_DUE_HOURS[risk])).replace(
            microsecond=0).isoformat()

    def create_case(self, actor: dict, data: dict) -> dict:
        self.require(actor, "write")
        person = (data.get("person_name") or "").strip()
        last_day = (data.get("last_day") or "").strip()
        if not person or not last_day:
            raise DomainError("person_name and last_day are required")
        departure = data.get("departure_type") or "resignation"
        if departure not in DEPARTURE_TYPES:
            raise DomainError(
                f"departure_type must be one of {', '.join(DEPARTURE_TYPES)}")
        system_ids = data.get("system_ids") or []
        if not isinstance(system_ids, list):
            raise DomainError("system_ids must be a list")
        systems = []
        seen: set[int] = set()
        for raw_sid in system_ids:
            try:
                sid = int(raw_sid)
            except (TypeError, ValueError):
                raise DomainError(f"system id {raw_sid!r} is not an integer") from None
            if sid in seen:
                continue
            seen.add(sid)
            system = self.get_system(actor["workspace_id"], sid)
            if not system:
                raise DomainError(f"system {sid} not found in this workspace", 404)
            systems.append(system)
        # Validate the date before inserting anything.
        self._due_at(last_day, "high")
        cur = self._execute(
            "INSERT INTO cases(workspace_id,person_name,person_email,department,"
            "manager,departure_type,last_day,created_by,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (actor["workspace_id"], person, (data.get("person_email") or "").strip(),
             (data.get("department") or "").strip(),
             (data.get("manager") or "").strip(), departure, last_day,
             actor["email"], now_iso()))
        case_id = cur.lastrowid

        # Order matters: inventory -> transfer ownership -> remove access ->
        # rotate shared secrets -> revoke personal tokens -> assets/handover
        # -> final verification. Removing access first can lock the company
        # out of assets the leaver owns; rotating before removal leaks the
        # new secret to the leaver.
        plan: list[tuple[str, str, str, str, int | None]] = [
            ("Inventory every account, key, domain and subscription they can reach",
             "inventory", "high", "IT", None),
            ("Transfer ownership of repos, domains, docs and billing accounts they own",
             "ownership_transfer", "critical", "IT", None),
        ]
        for system in systems:
            plan.append((f"Remove access: {system['name']}", "revoke_access",
                         system["risk"], system["owner_team"], system["id"]))
        for system in systems:
            if system["rotate_secrets"]:
                plan.append((f"Rotate shared secrets they could have seen: {system['name']}",
                             "rotate_secrets", system["risk"],
                             system["owner_team"], system["id"]))
        plan += [
            ("Revoke personal tokens, SSH/deploy keys and OAuth grants they created",
             "revoke_tokens", "critical", "Security", None),
            ("Change shared logins and move 2FA off their phone/authenticator",
             "shared_login", "high", "IT", None),
            ("Collect laptop, badge, hardware keys and other company assets",
             "asset_return", "medium", "HR", None),
            ("Knowledge transfer: owners named for every duty they held",
             "handover", "medium", "Manager", None),
            ("Final verification: re-check each system shows no remaining access",
             "verification", "high", "Security", None),
        ]
        for order, (title, kind, risk, team, system_id) in enumerate(plan):
            self._execute(
                "INSERT INTO tasks(workspace_id,case_id,system_id,title,kind,risk,"
                "owner_team,due_at,sort_order,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (actor["workspace_id"], case_id, system_id, title, kind, risk, team,
                 self._due_at(last_day, risk), order, now_iso()))
        self.audit(actor["workspace_id"], actor["email"], "case.create", "case",
                   case_id, {"person": person, "systems": [s["name"] for s in systems],
                             "tasks": len(plan)})
        return self.get_case(actor["workspace_id"], case_id)

    def _decorate_task(self, task: dict) -> dict:
        task = dict(task)
        task["overdue"] = (
            task["status"] not in ("done", "waived") and task["due_at"] < now_iso())
        return task

    def get_case(self, workspace_id: int, case_id: int) -> dict | None:
        case = self._one(
            "SELECT * FROM cases WHERE id=? AND workspace_id=?",
            (case_id, workspace_id))
        if not case:
            return None
        tasks = [self._decorate_task(t) for t in self._all(
            "SELECT * FROM tasks WHERE case_id=? ORDER BY sort_order, id", (case_id,))]
        open_others = sum(1 for t in tasks if t["kind"] != "verification"
                          and t["status"] not in ("done", "waived"))
        verification_closed = any(
            t["kind"] == "verification" and t["status"] in ("done", "waived")
            for t in tasks)
        for task in tasks:
            task["blocked_by_open_tasks"] = (
                open_others if task["kind"] == "verification" else 0)
            task["verification_closed"] = verification_closed
        case["tasks"] = tasks
        case["progress"] = self._progress(tasks)
        case["risk_score"] = self._risk_score(tasks)
        return case

    @staticmethod
    def _progress(tasks: list[dict]) -> dict:
        done = sum(1 for t in tasks if t["status"] in ("done", "waived"))
        return {"done": done, "total": len(tasks),
                "percent": round(100 * done / len(tasks)) if tasks else 100}

    @staticmethod
    def _risk_score(tasks: list[dict]) -> int:
        """0-100. Overdue work counts in full, work due within 24h counts
        half, future work counts a little; closed work counts nothing.
        A fresh case therefore starts low and climbs as deadlines pass."""
        total = sum(RISK_WEIGHT[t["risk"]] for t in tasks)
        if not total:
            return 0
        soon = (datetime.now(timezone.utc) + timedelta(hours=24)).replace(
            microsecond=0).isoformat()
        exposure = 0.0
        for task in tasks:
            if task["status"] in ("done", "waived"):
                continue
            weight = RISK_WEIGHT[task["risk"]]
            if task.get("overdue"):
                exposure += weight
            elif task["due_at"] <= soon:
                exposure += weight * 0.5
            else:
                exposure += weight * 0.15
        return min(100, round(100 * exposure / total))

    def list_cases(self, workspace_id: int, status: str | None = None) -> list[dict]:
        sql = "SELECT * FROM cases WHERE workspace_id=?"
        params: list = [workspace_id]
        if status:
            sql += " AND status=?"
            params.append(status)
        cases = self._all(sql + " ORDER BY id DESC", tuple(params))
        for case in cases:
            tasks = [self._decorate_task(t) for t in self._all(
                "SELECT * FROM tasks WHERE case_id=?", (case["id"],))]
            case["progress"] = self._progress(tasks)
            case["risk_score"] = self._risk_score(tasks)
            case["overdue_tasks"] = sum(1 for t in tasks if t["overdue"])
        return cases

    def transition_task(self, actor: dict, task_id: int, status: str,
                        evidence: str = "", waiver_reason: str = "") -> dict:
        self.require(actor, "write")
        if status not in TASK_STATUSES:
            raise DomainError(f"status must be one of {', '.join(TASK_STATUSES)}")
        task = self._one(
            "SELECT * FROM tasks WHERE id=? AND workspace_id=?",
            (task_id, actor["workspace_id"]))
        if not task:
            raise DomainError("task not found", 404)
        case = self._one("SELECT * FROM cases WHERE id=?", (task["case_id"],))
        if case["status"] != "open":
            raise DomainError(f"case is {case['status']}; tasks are read-only", 409)
        if status == "done" and task["risk"] in ("critical", "high") \
                and not evidence.strip():
            raise DomainError(
                "critical/high tasks need evidence before they can be closed "
                "(ticket link, screenshot reference, or who verified it)")
        if status == "waived":
            self.require(actor, "admin")
            if not waiver_reason.strip():
                raise DomainError("waiving a task requires a written reason")
        # Final verification is the one hard dependency: it certifies that
        # every other task is finished, so it cannot close (done or waived)
        # while any sibling is still open. All other tasks stay parallel,
        # so urgent access removal is never blocked. Symmetrically, a
        # prerequisite cannot be reopened once verification has closed;
        # reopen verification first so the record never claims a check
        # that no longer holds.
        siblings = self._all(
            "SELECT * FROM tasks WHERE case_id=? AND id<>?",
            (task["case_id"], task_id))
        if task["kind"] == "verification" and status in ("done", "waived"):
            open_siblings = [t for t in siblings
                             if t["status"] not in ("done", "waived")]
            if open_siblings:
                raise DomainError(
                    f"final verification cannot close: {len(open_siblings)} "
                    "task(s) still open; complete or waive them first", 409)
        if task["kind"] != "verification" and status not in ("done", "waived"):
            verification = [t for t in siblings if t["kind"] == "verification"]
            if verification and verification[0]["status"] in ("done", "waived"):
                raise DomainError(
                    "final verification is already closed; reopen it before "
                    "reopening a prerequisite task", 409)
        completed = status in ("done", "waived")
        # State change and its audit entry commit together: a crash must
        # never leave a closed task with no audit record (or vice versa).
        with self._lock:
            try:
                self.conn.execute(
                    "UPDATE tasks SET status=?, evidence=?, waiver_reason=?,"
                    " completed_by=?, completed_at=? WHERE id=?",
                    (status, evidence.strip(), waiver_reason.strip(),
                     actor["email"] if completed else "",
                     now_iso() if completed else None, task_id))
                self.audit(actor["workspace_id"], actor["email"],
                           f"task.{status}", "task", task_id,
                           {"title": task["title"], "case_id": task["case_id"],
                            "evidence": evidence.strip()[:500],
                            "waiver_reason": waiver_reason.strip()[:500]},
                           commit=False)
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise
        updated = self._one("SELECT * FROM tasks WHERE id=?", (task_id,))
        return self._decorate_task(updated)

    def complete_case(self, actor: dict, case_id: int) -> dict:
        self.require(actor, "write")
        case = self.get_case(actor["workspace_id"], case_id)
        if not case:
            raise DomainError("case not found", 404)
        if case["status"] != "open":
            raise DomainError(f"case is already {case['status']}", 409)
        open_tasks = [t for t in case["tasks"]
                      if t["status"] not in ("done", "waived")]
        if open_tasks:
            raise DomainError(
                f"{len(open_tasks)} task(s) still open; close or waive them first",
                409)
        self._execute(
            "UPDATE cases SET status='completed', completed_at=? WHERE id=?",
            (now_iso(), case_id))
        self.audit(actor["workspace_id"], actor["email"], "case.complete",
                   "case", case_id, {"person": case["person_name"]})
        return self.get_case(actor["workspace_id"], case_id)

    def cancel_case(self, actor: dict, case_id: int, reason: str = "") -> dict:
        self.require(actor, "admin")
        case = self.get_case(actor["workspace_id"], case_id)
        if not case:
            raise DomainError("case not found", 404)
        if case["status"] != "open":
            raise DomainError(f"case is already {case['status']}", 409)
        self._execute(
            "UPDATE cases SET status='cancelled', completed_at=? WHERE id=?",
            (now_iso(), case_id))
        self.audit(actor["workspace_id"], actor["email"], "case.cancel", "case",
                   case_id, {"reason": reason[:500]})
        return self.get_case(actor["workspace_id"], case_id)

    # -- dashboard / export ------------------------------------------------
    def dashboard(self, workspace_id: int) -> dict:
        cases = self.list_cases(workspace_id)
        open_cases = [c for c in cases if c["status"] == "open"]
        tasks = [self._decorate_task(t) for t in self._all(
            "SELECT t.* FROM tasks t JOIN cases c ON c.id=t.case_id"
            " WHERE t.workspace_id=? AND c.status='open'", (workspace_id,))]
        overdue = [t for t in tasks if t["overdue"]]
        by_risk = {risk: sum(1 for t in tasks
                             if t["risk"] == risk
                             and t["status"] not in ("done", "waived"))
                   for risk in RISKS}
        return {
            "open_cases": len(open_cases),
            "completed_cases": sum(1 for c in cases if c["status"] == "completed"),
            "open_tasks": sum(1 for t in tasks
                              if t["status"] not in ("done", "waived")),
            "overdue_tasks": len(overdue),
            "overdue_critical": sum(1 for t in overdue if t["risk"] == "critical"),
            "open_by_risk": by_risk,
            "highest_risk_cases": sorted(
                open_cases, key=lambda c: -c["risk_score"])[:5],
            "systems": len(self.list_systems(workspace_id)),
            "audit": self.verify_audit(workspace_id),
        }

    def evidence_pack(self, workspace_id: int, case_id: int) -> dict:
        case = self.get_case(workspace_id, case_id)
        if not case:
            raise DomainError("case not found", 404)
        return {
            "generated_at": now_iso(),
            "case": {k: v for k, v in case.items() if k != "tasks"},
            "tasks": case["tasks"],
            "audit_verification": self.verify_audit(workspace_id),
            "note": "Evidence text is recorded as entered by operators; "
                    "LeaverOps proves who recorded what and when, and that "
                    "the audit chain has not been altered since.",
        }

    # -- webhooks ----------------------------------------------------------
    def create_webhook(self, actor: dict, url: str, events: str = "") -> dict:
        self.require(actor, "admin")
        if not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
            raise DomainError("webhook URL must be https:// (http allowed for localhost)")
        allowed_events = {"case.created", "case.completed", "webhook.test"}
        requested = [e.strip() for e in (events or "").split(",") if e.strip()]
        unknown = [e for e in requested if e not in allowed_events]
        if unknown:
            raise DomainError(f"unknown webhook event(s): {', '.join(unknown)}")
        events = ",".join(requested)
        secret = "whsec_" + secrets.token_urlsafe(24)
        cur = self._execute(
            "INSERT INTO webhooks(workspace_id,url,secret_hash,events,created_at)"
            " VALUES(?,?,?,?,?)",
            (actor["workspace_id"], url,
             hashlib.sha256(secret.encode()).hexdigest(),
             events or "case.created,case.completed", now_iso()))
        self.audit(actor["workspace_id"], actor["email"], "webhook.create",
                   "webhook", cur.lastrowid, {"url": url})
        return {"id": cur.lastrowid, "url": url, "secret": secret,
                "note": "shown once; verify deliveries with "
                        "HMAC-SHA256(key=sha256(secret).hexdigest(), body)"}

    def list_webhooks(self, workspace_id: int) -> list[dict]:
        return self._all(
            "SELECT id,url,events,active,created_at FROM webhooks"
            " WHERE workspace_id=? ORDER BY id", (workspace_id,))

    def sign_webhook(self, webhook_id: int, workspace_id: int, body: bytes) -> str:
        row = self._one(
            "SELECT secret_hash FROM webhooks WHERE id=? AND workspace_id=?",
            (webhook_id, workspace_id))
        if not row:
            raise DomainError("webhook not found", 404)
        return hmac.new(row["secret_hash"].encode(), body, hashlib.sha256).hexdigest()


DEMO_SYSTEMS = [
    ("Google Workspace", "identity", "critical", "IT", "Suspend, then delete after data transfer; revoke app passwords.", 1),
    ("GitHub", "code", "critical", "Engineering", "Remove from org and outside-collaborator lists; review fine-grained tokens and deploy keys.", 1),
    ("AWS", "cloud", "critical", "Platform", "Disable IAM user, delete access keys, review roles they created.", 1),
    ("Slack", "communication", "high", "IT", "Deactivate account; transfer channel ownership.", 0),
    ("CRM", "saas", "high", "Sales Ops", "Reassign records, then deactivate seat.", 0),
    ("VPN", "network", "high", "Security", "Revoke certificate and remove from VPN groups.", 0),
    ("Finance / billing", "finance", "critical", "Finance", "Remove payment authority and billing contacts.", 1),
    ("Password manager", "security", "critical", "Security", "Remove from vaults; rotate every shared item they could view.", 1),
]


def seed_demo(store: Store) -> dict:
    """Create a demo workspace. Local evaluation only — change the password."""
    if store.has_users():
        raise DomainError("database already has users; demo seed refused", 409)
    owner = store.bootstrap("Acme Inc (demo)", "demo@leaverops.local",
                            "Demo Owner", "demo-password-change-me")
    actor = {"workspace_id": owner["workspace_id"], "email": owner["email"],
             "role": "owner"}
    systems = []
    for name, category, risk, team, instructions, rotate in DEMO_SYSTEMS:
        systems.append(store.create_system(actor, {
            "name": name, "category": category, "risk": risk, "owner_team": team,
            "instructions": instructions, "rotate_secrets": bool(rotate)}))
    last_day = (datetime.now(timezone.utc) + timedelta(days=5)).date().isoformat()
    case = store.create_case(actor, {
        "person_name": "Alex Example", "person_email": "alex@example.com",
        "department": "Engineering", "manager": "Sam Manager",
        "departure_type": "resignation", "last_day": last_day,
        "system_ids": [s["id"] for s in systems]})
    return {"workspace": "Acme Inc (demo)", "email": "demo@leaverops.local",
            "password": "demo-password-change-me", "case_id": case["id"],
            "systems": len(systems), "tasks": len(case["tasks"])}
