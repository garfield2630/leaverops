"""HTTP layer: REST API + single-page operator console.

Standard library only. Cookie sessions for humans, Bearer API keys for
machines. Cookie-authenticated mutations must send ``X-LeaverOps-Request: 1``
(a simple, effective CSRF barrier for a same-site JSON API).
"""
from __future__ import annotations

import csv
import io
import json
import re
import sys
import time
import urllib.request
from collections import defaultdict
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__
from .core import DomainError, Store, now_iso

MAX_BODY = 1_000_000
_login_attempts: dict[str, list[float]] = defaultdict(list)


def _rate_limited(ip: str) -> bool:
    now = time.time()
    attempts = [t for t in _login_attempts[ip] if now - t < 300]
    _login_attempts[ip] = attempts
    return len(attempts) >= 20


class App:
    def __init__(self, store: Store):
        self.store = store

    # -- helpers -----------------------------------------------------------
    def actor(self, headers) -> tuple[dict | None, bool]:
        """Return (actor, via_cookie)."""
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return self.store.actor_for_api_key(auth[7:].strip()), False
        jar = cookies.SimpleCookie(headers.get("Cookie", ""))
        morsel = jar.get("leaverops_session")
        if morsel:
            return self.store.user_for_session(morsel.value), True
        return None, False

    def require(self, headers, action: str) -> dict:
        actor, via_cookie = self.actor(headers)
        Store.require(actor, action)
        if via_cookie and action != "read" \
                and headers.get("X-LeaverOps-Request") != "1":
            raise DomainError("missing X-LeaverOps-Request header", 403)
        return actor

    # -- routing -----------------------------------------------------------
    def handle(self, method: str, path: str, query: dict, headers,
               body: bytes, client_ip: str) -> tuple[int, str, bytes, dict]:
        try:
            return self._route(method, path, query, headers, body, client_ip)
        except DomainError as exc:
            return self._json(exc.status, {"error": str(exc)})
        except (ValueError, KeyError, TypeError) as exc:
            return self._json(400, {"error": f"bad request: {exc}"})
        except Exception as exc:  # never leak internals or drop the request
            print(f"unhandled error: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return self._json(500, {"error": "internal server error"})

    @staticmethod
    def _json(status: int, payload, extra_headers: dict | None = None):
        data = json.dumps(payload, ensure_ascii=False).encode()
        return status, "application/json; charset=utf-8", data, extra_headers or {}

    @staticmethod
    def _payload(body: bytes) -> dict:
        if not body:
            return {}
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise DomainError("JSON object expected")
        return data

    def _route(self, method, path, query, headers, body, client_ip):
        store = self.store
        if path == "/" and method == "GET":
            return 200, "text/html; charset=utf-8", INDEX_HTML.encode(), {}
        if path == "/healthz":
            return self._json(200, {"ok": True, "version": __version__,
                                    "time": now_iso()})
        if path == "/api/v1/bootstrap" and method == "POST":
            data = self._payload(body)
            user = store.bootstrap(data.get("workspace_name", ""),
                                   data.get("email", ""), data.get("name", ""),
                                   data.get("password", ""))
            return self._login_response(user)
        if path == "/api/v1/login" and method == "POST":
            if _rate_limited(client_ip):
                raise DomainError("too many login attempts; wait 5 minutes", 429)
            data = self._payload(body)
            user = store.authenticate(data.get("email", ""),
                                      data.get("password", ""),
                                      data.get("workspace_slug", ""))
            if not user:
                _login_attempts[client_ip].append(time.time())
                raise DomainError("invalid email or password", 401)
            return self._login_response(user)
        if path == "/api/v1/logout" and method == "POST":
            jar = cookies.SimpleCookie(headers.get("Cookie", ""))
            if jar.get("leaverops_session"):
                store.delete_session(jar["leaverops_session"].value)
            return self._json(200, {"ok": True},
                              {"Set-Cookie": "leaverops_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"})

        # Everything below needs auth.
        if path == "/api/v1/me" and method == "GET":
            actor = self.require(headers, "read")
            return self._json(200, {"user": actor,
                                    "bootstrapped": store.has_users()})
        if path == "/api/v1/dashboard" and method == "GET":
            actor = self.require(headers, "read")
            return self._json(200, store.dashboard(actor["workspace_id"]))
        if path == "/api/v1/systems":
            if method == "GET":
                actor = self.require(headers, "read")
                return self._json(200, {"systems": store.list_systems(actor["workspace_id"])})
            if method == "POST":
                actor = self.require(headers, "write")
                return self._json(201, store.create_system(actor, self._payload(body)))
        if path == "/api/v1/systems/import" and method == "POST":
            actor = self.require(headers, "write")
            text = body.decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(text)))
            if not rows:
                raise DomainError("CSV with a header row is required")
            return self._json(200, store.import_systems_csv(actor, rows))
        if path == "/api/v1/users":
            if method == "GET":
                actor = self.require(headers, "admin")
                return self._json(200, {"users": store.list_users(actor["workspace_id"])})
            if method == "POST":
                actor = self.require(headers, "admin")
                data = self._payload(body)
                return self._json(201, store.create_user(
                    actor, data.get("email", ""), data.get("name", ""),
                    data.get("role", "viewer"), data.get("password", "")))
        if path == "/api/v1/cases":
            if method == "GET":
                actor = self.require(headers, "read")
                status = (query.get("status") or [None])[0]
                return self._json(200, {"cases": store.list_cases(actor["workspace_id"], status)})
            if method == "POST":
                actor = self.require(headers, "write")
                case = store.create_case(actor, self._payload(body))
                self._fire_webhooks(actor["workspace_id"], "case.created",
                                    {"case_id": case["id"], "person": case["person_name"]})
                return self._json(201, case)
        match = re.fullmatch(r"/api/v1/cases/(\d+)", path)
        if match and method == "GET":
            actor = self.require(headers, "read")
            case = store.get_case(actor["workspace_id"], int(match.group(1)))
            if not case:
                raise DomainError("case not found", 404)
            return self._json(200, case)
        match = re.fullmatch(r"/api/v1/cases/(\d+)/(complete|cancel)", path)
        if match and method == "POST":
            case_id, action = int(match.group(1)), match.group(2)
            if action == "complete":
                actor = self.require(headers, "write")
                case = store.complete_case(actor, case_id)
                self._fire_webhooks(actor["workspace_id"], "case.completed",
                                    {"case_id": case_id, "person": case["person_name"]})
                return self._json(200, case)
            actor = self.require(headers, "admin")
            return self._json(200, store.cancel_case(
                actor, case_id, self._payload(body).get("reason", "")))
        match = re.fullmatch(r"/api/v1/cases/(\d+)/evidence\.json", path)
        if match and method == "GET":
            actor = self.require(headers, "read")
            pack = store.evidence_pack(actor["workspace_id"], int(match.group(1)))
            return self._json(200, pack, {
                "Content-Disposition":
                f'attachment; filename="leaverops-case-{match.group(1)}-evidence.json"'})
        match = re.fullmatch(r"/api/v1/tasks/(\d+)/transition", path)
        if match and method == "POST":
            actor = self.require(headers, "write")
            data = self._payload(body)
            return self._json(200, store.transition_task(
                actor, int(match.group(1)), data.get("status", ""),
                data.get("evidence", ""), data.get("waiver_reason", "")))
        if path == "/api/v1/audit" and method == "GET":
            actor = self.require(headers, "read")
            return self._json(200, {"entries": store.list_audit(actor["workspace_id"])})
        if path == "/api/v1/audit/verify" and method == "GET":
            actor = self.require(headers, "read")
            return self._json(200, store.verify_audit(actor["workspace_id"]))
        if path == "/api/v1/export/cases.csv" and method == "GET":
            actor = self.require(headers, "read")
            return self._cases_csv(actor["workspace_id"])
        if path == "/api/v1/api-keys":
            if method == "GET":
                actor = self.require(headers, "admin")
                return self._json(200, {"api_keys": store.list_api_keys(actor["workspace_id"])})
            if method == "POST":
                actor = self.require(headers, "admin")
                data = self._payload(body)
                return self._json(201, store.create_api_key(
                    actor, data.get("name", ""), data.get("scopes") or ["read"]))
        match = re.fullmatch(r"/api/v1/api-keys/(\d+)", path)
        if match and method == "DELETE":
            actor = self.require(headers, "admin")
            store.revoke_api_key(actor, int(match.group(1)))
            return self._json(200, {"ok": True})
        if path == "/api/v1/webhooks":
            if method == "GET":
                actor = self.require(headers, "admin")
                return self._json(200, {"webhooks": store.list_webhooks(actor["workspace_id"])})
            if method == "POST":
                actor = self.require(headers, "admin")
                data = self._payload(body)
                return self._json(201, store.create_webhook(
                    actor, data.get("url", ""), data.get("events", "")))
        match = re.fullmatch(r"/api/v1/webhooks/(\d+)/test", path)
        if match and method == "POST":
            actor = self.require(headers, "admin")
            result = self._deliver(actor["workspace_id"], int(match.group(1)),
                                   "webhook.test", {"hello": "from LeaverOps"})
            return self._json(200, result)
        raise DomainError("not found", 404)

    def _login_response(self, user: dict):
        token = self.store.create_session(user["id"])
        cookie = (f"leaverops_session={token}; Path=/; Max-Age={14 * 86400}; "
                  "HttpOnly; SameSite=Lax")
        return self._json(200, {"user": user}, {"Set-Cookie": cookie})

    def _cases_csv(self, workspace_id: int):
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["case_id", "person", "email", "department", "manager",
                         "departure_type", "last_day", "status", "progress_percent",
                         "risk_score", "overdue_tasks"])
        for case in self.store.list_cases(workspace_id):
            writer.writerow([case["id"], case["person_name"], case["person_email"],
                             case["department"], case["manager"],
                             case["departure_type"], case["last_day"], case["status"],
                             case["progress"]["percent"], case["risk_score"],
                             case["overdue_tasks"]])
        return (200, "text/csv; charset=utf-8", out.getvalue().encode(),
                {"Content-Disposition": 'attachment; filename="leaverops-cases.csv"'})

    # -- webhooks ----------------------------------------------------------
    def _fire_webhooks(self, workspace_id: int, event: str, payload: dict) -> None:
        for hook in self.store.list_webhooks(workspace_id):
            if hook["active"] and event in hook["events"].split(","):
                try:
                    self._deliver(workspace_id, hook["id"], event, payload)
                except Exception:
                    pass  # delivery failures never block the operator action

    def _deliver(self, workspace_id: int, webhook_id: int, event: str,
                 payload: dict) -> dict:
        hook = next((h for h in self.store.list_webhooks(workspace_id)
                     if h["id"] == webhook_id), None)
        if not hook:
            raise DomainError("webhook not found", 404)
        body = json.dumps({"event": event, "sent_at": now_iso(), "data": payload},
                          ensure_ascii=False).encode()
        signature = self.store.sign_webhook(webhook_id, workspace_id, body)
        request = urllib.request.Request(
            hook["url"], data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "X-LeaverOps-Event": event,
                     "X-LeaverOps-Signature": f"sha256={signature}"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return {"ok": 200 <= response.status < 300, "status": response.status}
        except Exception as exc:  # surfaced to the admin who pressed "test"
            return {"ok": False, "error": str(exc)}


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"LeaverOps/{__version__}"

        def log_message(self, fmt, *args):  # keep stdout clean
            pass

        def _dispatch(self, method: str):
            parsed = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0:
                self._send(400, "application/json",
                           b'{"error":"invalid Content-Length"}', {})
                return
            if length > MAX_BODY:
                self._send(413, "application/json", b'{"error":"body too large"}', {})
                return
            body = self.rfile.read(length) if length else b""
            status, content_type, data, extra = app.handle(
                method, parsed.path, parse_qs(parsed.query), self.headers,
                body, self.client_address[0])
            self._send(status, content_type, data, extra)

        def _send(self, status, content_type, data, extra):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'")
            for key, value in extra.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def serve(db_path: str, host: str = "127.0.0.1", port: int = 8080) -> None:
    app = App(Store(db_path))
    server = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"LeaverOps {__version__} listening on http://{host}:{port} (db: {db_path})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


INDEX_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LeaverOps — Offboarding &amp; Access Revocation</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;
--accent:#2f81f7;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:16px 24px;border-bottom:1px solid var(--line)}
h1{font-size:20px;margin:0}h1 span{color:var(--accent)}h2{font-size:16px;margin:0 0 12px}
main{max-width:1180px;margin:0 auto;padding:24px;display:grid;gap:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:14px}
.stat b{font-size:28px;display:block}.stat small{color:var(--muted)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}@media(max-width:860px){.grid{grid-template-columns:1fr}}
input,select,textarea{width:100%;padding:9px 11px;margin:4px 0 10px;background:var(--bg);border:1px solid var(--line);border-radius:8px;color:var(--text)}
label{font-size:13px;color:var(--muted)}
button{background:var(--accent);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer;font-weight:600}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}
button.small{padding:4px 10px;font-size:12px}
button:disabled{opacity:.45;cursor:not-allowed}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line)}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
.critical{color:var(--bad);border-color:var(--bad)}.high{color:var(--warn);border-color:var(--warn)}
.done,.waived{color:var(--ok)}.overdue{color:var(--bad);font-weight:700}
.muted{color:var(--muted);font-size:13px}.hidden{display:none}
.checks{display:grid;grid-template-columns:1fr 1fr;gap:2px 14px;margin:6px 0 12px}
.checks label{display:flex;gap:8px;align-items:center;color:var(--text);font-size:14px}
.checks input{width:auto;margin:0}
#msg{white-space:pre-wrap;color:var(--warn);font-size:14px}
.headRight{display:flex;align-items:center;gap:10px}#lang{width:auto;margin:0;padding:5px 8px}
</style></head><body>
<header><h1>Leaver<span>Ops</span></h1>
<div class="headRight"><span id="who" class="muted"></span>
<select id="lang" aria-label="Language / 语言"><option value="en">English</option><option value="zh">中文</option></select>
<button id="logout" class="ghost small hidden" data-i18n="logout">Log out</button></div></header>
<main>
<div id="msg"></div>

<section id="auth" class="card hidden">
<h2 id="authTitle">Log in</h2>
<div id="bootstrapFields" class="hidden">
<label data-i18n="workspaceName">Workspace / company name</label><input id="wsName" placeholder="Acme Inc">
<label data-i18n="yourName">Your name</label><input id="myName" placeholder="Alex Admin"></div>
<label data-i18n="email">Email</label><input id="email" type="email" autocomplete="username">
<label data-i18n="password">Password (min. 10 characters)</label><input id="password" type="password" autocomplete="current-password">
<div id="slugField"><label data-i18n="workspaceSlug">Workspace slug (only if your email is in multiple workspaces)</label><input id="wsSlug" autocomplete="organization"></div>
<button id="authBtn">Log in</button>
<p class="muted" id="authHint"></p>
</section>

<div id="app" class="hidden" style="display:grid;gap:20px">
<section class="card"><h2 data-i18n="dashboard">Dashboard</h2><div class="stats" id="stats"></div>
<p class="muted" id="auditLine"></p></section>

<div class="grid">
<section class="card"><h2 data-i18n="newCase">New offboarding case</h2>
<label data-i18n="personName">Person name</label><input id="pName">
<label data-i18n="workEmail">Work email</label><input id="pEmail" type="email">
<label data-i18n="department">Department</label><input id="pDept">
<label data-i18n="manager">Manager</label><input id="pManager">
<label data-i18n="departureType">Departure type</label><select id="pType">
<option value="resignation"></option><option value="termination"></option><option value="contract_end"></option>
<option value="transfer"></option><option value="retirement"></option><option value="other"></option></select>
<label data-i18n="lastDay">Last working day</label><input id="pLast" type="date">
<label data-i18n="systemsAccess">Systems they can access</label><div class="checks" id="sysChecks"></div>
<button id="createCase" data-i18n="createCase">Create case &amp; generate tasks</button></section>

<section class="card"><h2 data-i18n="systemsCatalog">Systems catalog</h2>
<div id="sysList"></div>
<h2 style="margin-top:18px" data-i18n="addSystem">Add system</h2>
<label data-i18n="name">Name</label><input id="sName" placeholder="GitHub">
<label data-i18n="risk">Risk</label><select id="sRisk"><option value="critical"></option><option value="high"></option>
<option value="medium" selected></option><option value="low"></option></select>
<label data-i18n="ownerTeam">Owner team</label><input id="sTeam" value="IT">
<label style="display:flex;gap:8px;align-items:center;margin:6px 0 10px"><input type="checkbox" id="sRotate" style="width:auto;margin:0"> <span data-i18n="rotateSecrets">Shared secrets must be rotated</span></label>
<label data-i18n="instructions">Revocation instructions</label><textarea id="sInstr" rows="2"></textarea>
<button id="createSystem" data-i18n="addSystemBtn">Add system</button></section>
</div>

<section class="card"><h2 data-i18n="cases">Cases</h2><div id="caseList"></div></section>
<section class="card hidden" id="caseDetail"></section>
</div>
</main>
<script>
const $=id=>document.getElementById(id);
const I18N={
en:{logout:"Log out",login:"Log in",createWorkspace:"Create workspace",createWorkspaceBtn:"Create workspace & owner account",
workspaceName:"Workspace / company name",yourName:"Your name",email:"Email",password:"Password (min. 10 characters)",
workspaceSlug:"Workspace slug (only if your email is in multiple workspaces)",
firstRun:'First run on a fresh database? <a href="#" id="toBootstrap" style="color:var(--accent)">Create the workspace</a> · Demo: run <code>leaverops demo</code>',
dashboard:"Dashboard",newCase:"New offboarding case",personName:"Person name",workEmail:"Work email",department:"Department",
manager:"Manager",departureType:"Departure type",lastDay:"Last working day",systemsAccess:"Systems they can access",
createCase:"Create case & generate tasks",systemsCatalog:"Systems catalog",addSystem:"Add system",name:"Name",risk:"Risk",
ownerTeam:"Owner team",rotateSecrets:"Shared secrets must be rotated",instructions:"Revocation instructions",addSystemBtn:"Add system",
cases:"Cases",openCases:"Open cases",openTasks:"Open tasks",overdueTasks:"Overdue tasks",overdueCritical:"Overdue critical",
systemsTracked:"Systems tracked",completedCases:"Completed cases",addSystemsFirst:"Add systems first →",system:"System",owner:"Owner",rotateQ:"Rotate?",
yes:"yes",person:"Person",status:"Status",progress:"Progress",overdue:"Overdue",open:"Open",exportCsv:"Export cases CSV",
auditOk:(n,h)=>`Audit chain verified: ${n} entries, head ${h}…`,auditBroken:id=>`⚠ Audit chain BROKEN at entry ${id}`,
riskScore:"risk",evidencePack:"Download evidence pack (JSON)",task:"Task",due:"Due",action:"Action",done:"Done",waive:"Waive",
evidence:"Evidence",waived:"Waived",completeCase:"Complete case",
evidencePrompt:"Evidence (ticket link / who verified). Required for critical & high tasks:",
waiverPrompt:"Waiver reason (admin only, recorded in audit log):",
verifyBlocked:n=>`Waiting on ${n} open task(s) — final verification unlocks when all others are done or waived`,
risks:{critical:"critical",high:"high",medium:"medium",low:"low"},
statuses:{pending:"pending",in_progress:"in progress",blocked:"blocked",done:"done",waived:"waived",open:"open",completed:"completed",cancelled:"cancelled"},
departures:{resignation:"resignation",termination:"termination",contract_end:"contract end",transfer:"transfer",retirement:"retirement",other:"other"},
roles:{owner:"owner",admin:"admin",operator:"operator",auditor:"auditor",viewer:"viewer"},
kinds:{inventory:"Inventory every account, key, domain and subscription they can reach",
ownership_transfer:"Transfer ownership of repos, domains, docs and billing accounts they own",
revoke_access:s=>`Remove access: ${s}`,rotate_secrets:s=>`Rotate shared secrets they could have seen: ${s}`,
revoke_tokens:"Revoke personal tokens, SSH/deploy keys and OAuth grants they created",
shared_login:"Change shared logins and move 2FA off their phone/authenticator",
asset_return:"Collect laptop, badge, hardware keys and other company assets",
handover:"Knowledge transfer: owners named for every duty they held",
verification:"Final verification: re-check each system shows no remaining access"}},
zh:{logout:"退出登录",login:"登录",createWorkspace:"创建工作区",createWorkspaceBtn:"创建工作区和所有者账号",
workspaceName:"工作区 / 公司名称",yourName:"你的姓名",email:"邮箱",password:"密码（至少 10 个字符）",
workspaceSlug:"工作区标识（仅当同一邮箱属于多个工作区时填写）",
firstRun:'首次在新数据库上运行？<a href="#" id="toBootstrap" style="color:var(--accent)">创建工作区</a> · 演示：运行 <code>leaverops demo</code>',
dashboard:"仪表盘",newCase:"新建离职案例",personName:"员工姓名",workEmail:"工作邮箱",department:"部门",
manager:"直属经理",departureType:"离职类型",lastDay:"最后工作日",systemsAccess:"该员工可访问的系统",
createCase:"创建案例并生成任务",systemsCatalog:"系统台账",addSystem:"添加系统",name:"名称",risk:"风险等级",
ownerTeam:"负责团队",rotateSecrets:"需要轮换共享密钥",instructions:"权限回收操作说明",addSystemBtn:"添加系统",
cases:"离职案例",openCases:"进行中的案例",openTasks:"未完成任务",overdueTasks:"逾期任务",overdueCritical:"逾期关键任务",
systemsTracked:"已登记系统",completedCases:"已完成案例",addSystemsFirst:"请先添加系统 →",system:"系统",owner:"负责团队",rotateQ:"轮换密钥？",
yes:"是",person:"员工",status:"状态",progress:"进度",overdue:"逾期",open:"打开",exportCsv:"导出案例 CSV",
auditOk:(n,h)=>`审计链校验通过：共 ${n} 条记录，链头 ${h}…`,auditBroken:id=>`⚠ 审计链在第 ${id} 条记录处断裂`,
riskScore:"风险分",evidencePack:"下载证据包（JSON）",task:"任务",due:"截止时间",action:"操作",done:"完成",waive:"豁免",
evidence:"证据",waived:"豁免理由",completeCase:"完成案例",
evidencePrompt:"证据（工单链接 / 核实人）。关键与高风险任务必填：",
waiverPrompt:"豁免理由（仅管理员可豁免，理由记入审计日志）：",
verifyBlocked:n=>`还有 ${n} 项任务未关闭——全部完成或合法豁免后才能做最终核验`,
risks:{critical:"关键",high:"高",medium:"中",low:"低"},
statuses:{pending:"待处理",in_progress:"进行中",blocked:"已阻塞",done:"已完成",waived:"已豁免",open:"进行中",completed:"已完成",cancelled:"已取消"},
departures:{resignation:"主动离职",termination:"解除劳动合同",contract_end:"合同到期",transfer:"内部调动",retirement:"退休",other:"其他"},
roles:{owner:"所有者",admin:"管理员",operator:"操作员",auditor:"审计员",viewer:"查看者"},
kinds:{inventory:"盘点该员工能访问的全部账号、密钥、域名和订阅",
ownership_transfer:"转移其名下的仓库、域名、文档和付款账号所有权",
revoke_access:s=>`删除访问权限：${s}`,rotate_secrets:s=>`轮换其可能见过的共享密钥：${s}`,
revoke_tokens:"吊销其创建的个人令牌、SSH/部署密钥和 OAuth 授权",
shared_login:"修改共享账号密码，并将二次验证移出其手机/验证器",
asset_return:"回收笔记本电脑、门禁卡、硬件密钥等公司资产",
handover:"知识交接：为其每项职责指定接手人",
verification:"最终核验：逐个系统复查，确认无残留访问权限"}}
};
let lang=localStorage.getItem("leaverops-lang")||((navigator.language||"").toLowerCase().startsWith("zh")?"zh":"en");
let bootstrapped=true, systems=[], currentUser=null, currentCaseId=null;
const t=k=>I18N[lang][k]??k;
function taskTitle(task){
  const kind=I18N[lang].kinds[task.kind];
  if(!kind) return task.title;
  if(typeof kind==="function"){
    const suffix=task.title.includes(":")?task.title.split(":").slice(1).join(":").trim():"";
    return kind(suffix);
  }
  return kind;
}
function applyLang(){
  document.documentElement.lang=lang==="zh"?"zh-CN":"en";
  $("lang").value=lang;
  document.querySelectorAll("[data-i18n]").forEach(el=>el.textContent=t(el.dataset.i18n));
  document.querySelectorAll("#pType option").forEach(o=>o.textContent=I18N[lang].departures[o.value]||o.value);
  document.querySelectorAll("#sRisk option").forEach(o=>o.textContent=I18N[lang].risks[o.value]||o.value);
  $("authTitle").textContent=bootstrapped?t("login"):t("createWorkspace");
  $("authBtn").textContent=bootstrapped?t("login"):t("createWorkspaceBtn");
  $("authHint").innerHTML=t("firstRun");
  const link=$("toBootstrap");
  if(link)link.onclick=ev=>{ev.preventDefault();bootstrapped=false;
    $("bootstrapFields").classList.remove("hidden");$("slugField").classList.add("hidden");applyLang()};
  if(currentUser)$("who").textContent=currentUser.email+" · "+(I18N[lang].roles[currentUser.role]||currentUser.role)
    +(currentUser.workspace_slug?" · "+currentUser.workspace_slug:"");
}
$("lang").onchange=async()=>{lang=$("lang").value;localStorage.setItem("leaverops-lang",lang);applyLang();
  if(currentUser){await refresh();if(currentCaseId)openCase(currentCaseId)}};
async function api(method,path,data){
  const r=await fetch(path,{method,headers:{"Content-Type":"application/json","X-LeaverOps-Request":"1"},
    body:data?JSON.stringify(data):undefined});
  const j=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.error||("HTTP "+r.status));
  return j;
}
function show(e){
  let msg=e?String(e.message||e):"";
  if(lang==="zh"&&msg){
    msg=msg.replace(/final verification cannot close: (\d+) task\(s\) still open; complete or waive them first/,
      "最终核验不能关闭：还有 $1 项任务未完成，请先完成或合法豁免")
      .replace("final verification is already closed; reopen it before reopening a prerequisite task",
      "最终核验已关闭；请先重新打开最终核验，再重新打开前置任务")
      .replace(/critical\/high tasks need evidence.*/, "关键/高风险任务必须填写证据后才能关闭")
      .replace("waiving a task requires a written reason","豁免任务必须填写理由")
      .replace(/role '(.+)' cannot perform '(.+)'/,"当前角色无权执行此操作")
      .replace("invalid email or password","邮箱或密码不正确")
      .replace(/this email exists in multiple workspaces.*/,"该邮箱属于多个工作区，请填写工作区标识后登录")
      .replace(/(\d+) task\(s\) still open; close or waive them first/,"还有 $1 项任务未关闭，请先完成或豁免");
  }
  $("msg").textContent=msg;
}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}

async function boot(){
  applyLang();
  try{const me=await api("GET","/api/v1/me");enter(me.user)}
  catch(e){$("auth").classList.remove("hidden");applyLang()}
}
function enter(user){
  currentUser=user;
  $("auth").classList.add("hidden");$("app").classList.remove("hidden");
  $("logout").classList.remove("hidden");show("");applyLang();
  refresh();
}
$("authBtn").onclick=async()=>{try{
  const data={email:$("email").value,password:$("password").value};
  const r=bootstrapped?await api("POST","/api/v1/login",{...data,workspace_slug:$("wsSlug").value})
    :await api("POST","/api/v1/bootstrap",{...data,workspace_name:$("wsName").value,name:$("myName").value});
  enter(r.user);
}catch(e){show(e)}};
$("logout").onclick=async()=>{await api("POST","/api/v1/logout",{});location.reload()};

async function refresh(){
  const [dash,sys,cases]=await Promise.all([
    api("GET","/api/v1/dashboard"),api("GET","/api/v1/systems"),api("GET","/api/v1/cases")]);
  systems=sys.systems;
  $("stats").innerHTML=[[t("openCases"),dash.open_cases],[t("openTasks"),dash.open_tasks],
    [t("overdueTasks"),dash.overdue_tasks],[t("overdueCritical"),dash.overdue_critical],
    [t("systemsTracked"),dash.systems],[t("completedCases"),dash.completed_cases]]
    .map(([k,v])=>`<div class="stat"><b>${v}</b><small>${k}</small></div>`).join("");
  $("auditLine").textContent=dash.audit.ok
    ?t("auditOk")(dash.audit.entries,String(dash.audit.head).slice(0,16))
    :t("auditBroken")(dash.audit.broken_at);
  $("sysChecks").innerHTML=systems.map(s=>
    `<label><input type="checkbox" value="${s.id}" checked> ${esc(s.name)} <span class="badge ${s.risk}">${I18N[lang].risks[s.risk]||s.risk}</span></label>`).join("")
    ||`<span class="muted">${t("addSystemsFirst")}</span>`;
  $("sysList").innerHTML=`<table><tr><th>${t("system")}</th><th>${t("risk")}</th><th>${t("owner")}</th><th>${t("rotateQ")}</th></tr>`+
    systems.map(s=>`<tr><td>${esc(s.name)}</td><td><span class="badge ${s.risk}">${I18N[lang].risks[s.risk]||s.risk}</span></td><td>${esc(s.owner_team)}</td><td>${s.rotate_secrets?t("yes"):"—"}</td></tr>`).join("")+"</table>";
  $("caseList").innerHTML=`<table><tr><th>${t("person")}</th><th>${t("lastDay")}</th><th>${t("status")}</th><th>${t("progress")}</th><th>${t("riskScore")}</th><th>${t("overdue")}</th><th></th></tr>`+
    cases.cases.map(c=>`<tr><td>${esc(c.person_name)}<div class="muted">${esc(c.department)}</div></td>
      <td>${esc(c.last_day)}</td><td>${I18N[lang].statuses[c.status]||esc(c.status)}</td><td>${c.progress.done}/${c.progress.total} (${c.progress.percent}%)</td>
      <td><b>${c.risk_score}</b></td><td class="${c.overdue_tasks?"overdue":""}">${c.overdue_tasks}</td>
      <td><button class="ghost small" onclick="openCase(${c.id})">${t("open")}</button></td></tr>`).join("")+"</table>"
    +`<p class="muted"><a href="/api/v1/export/cases.csv" style="color:var(--accent)">${t("exportCsv")}</a></p>`;
}
$("createSystem").onclick=async()=>{try{
  await api("POST","/api/v1/systems",{name:$("sName").value,risk:$("sRisk").value,
    owner_team:$("sTeam").value,rotate_secrets:$("sRotate").checked,instructions:$("sInstr").value});
  $("sName").value="";refresh();
}catch(e){show(e)}};
$("createCase").onclick=async()=>{try{
  const ids=[...document.querySelectorAll("#sysChecks input:checked")].map(x=>Number(x.value));
  const c=await api("POST","/api/v1/cases",{person_name:$("pName").value,person_email:$("pEmail").value,
    department:$("pDept").value,manager:$("pManager").value,departure_type:$("pType").value,
    last_day:$("pLast").value,system_ids:ids});
  await refresh();openCase(c.id);
}catch(e){show(e)}};

async function openCase(id){
  currentCaseId=id;
  const c=await api("GET","/api/v1/cases/"+id);
  const el=$("caseDetail");el.classList.remove("hidden");
  el.innerHTML=`<h2>${esc(c.person_name)} — ${I18N[lang].statuses[c.status]||esc(c.status)} · ${t("riskScore")} ${c.risk_score} · ${c.progress.percent}%</h2>
  <p class="muted">${t("lastDay")} ${esc(c.last_day)} · ${I18N[lang].departures[c.departure_type]||esc(c.departure_type)} · ${t("manager")} ${esc(c.manager)||"—"}
  · <a style="color:var(--accent)" href="/api/v1/cases/${c.id}/evidence.json">${t("evidencePack")}</a></p>
  <table><tr><th>#</th><th>${t("task")}</th><th>${t("risk")}</th><th>${t("owner")}</th><th>${t("due")}</th><th>${t("status")}</th><th>${t("action")}</th></tr>`+
  c.tasks.map((task,i)=>{
    const blocked=task.kind==="verification"&&task.blocked_by_open_tasks>0;
    return `<tr><td>${i+1}</td><td>${esc(taskTitle(task))}${task.evidence?`<div class="muted">${t("evidence")}: ${esc(task.evidence)}</div>`:""}
    ${task.waiver_reason?`<div class="muted">${t("waived")}: ${esc(task.waiver_reason)}</div>`:""}
    ${blocked&&!["done","waived"].includes(task.status)?`<div class="muted">${t("verifyBlocked")(task.blocked_by_open_tasks)}</div>`:""}</td>
    <td><span class="badge ${task.risk}">${I18N[lang].risks[task.risk]||task.risk}</span></td><td>${esc(task.owner_team)}</td>
    <td class="${task.overdue?"overdue":""}">${esc(task.due_at.slice(0,16).replace("T"," "))}${task.overdue?" ⚠":""}</td>
    <td class="${task.status}">${I18N[lang].statuses[task.status]||task.status}</td>
    <td>${c.status==="open"&&!["done","waived"].includes(task.status)?
      `<button class="small" ${blocked?"disabled":""} onclick="closeTask(${task.id},${c.id})">${t("done")}</button>
       <button class="ghost small" ${blocked?"disabled":""} onclick="waiveTask(${task.id},${c.id})">${t("waive")}</button>`:""}</td></tr>`}).join("")+
  `</table>${c.status==="open"?`<p><button onclick="completeCase(${c.id})">${t("completeCase")}</button></p>`:""}`;
  el.scrollIntoView({behavior:"smooth"});
}
async function closeTask(taskId,caseId){
  const evidence=prompt(t("evidencePrompt"),"");
  if(evidence===null)return;
  try{await api("POST",`/api/v1/tasks/${taskId}/transition`,{status:"done",evidence});
    await refresh();openCase(caseId);}catch(e){show(e)}
}
async function waiveTask(taskId,caseId){
  const reason=prompt(t("waiverPrompt"),"");
  if(!reason)return;
  try{await api("POST",`/api/v1/tasks/${taskId}/transition`,{status:"waived",waiver_reason:reason});
    await refresh();openCase(caseId);}catch(e){show(e)}
}
async function completeCase(id){
  try{await api("POST",`/api/v1/cases/${id}/complete`,{});await refresh();openCase(id);}
  catch(e){show(e)}
}
boot();
</script></body></html>
"""
