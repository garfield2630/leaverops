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
            user = store.authenticate(data.get("email", ""), data.get("password", ""))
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
            length = int(self.headers.get("Content-Length") or 0)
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
header{display:flex;justify-content:space-between;align-items:center;padding:16px 24px;border-bottom:1px solid var(--line)}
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
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line)}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
.critical{color:var(--bad);border-color:var(--bad)}.high{color:var(--warn);border-color:var(--warn)}
.done,.waived{color:var(--ok)}.overdue{color:var(--bad);font-weight:700}
.muted{color:var(--muted);font-size:13px}.hidden{display:none}
.checks{display:grid;grid-template-columns:1fr 1fr;gap:2px 14px;margin:6px 0 12px}
.checks label{display:flex;gap:8px;align-items:center;color:var(--text);font-size:14px}
.checks input{width:auto;margin:0}
#msg{white-space:pre-wrap;color:var(--warn);font-size:14px}
</style></head><body>
<header><h1>Leaver<span>Ops</span></h1>
<div><span id="who" class="muted"></span> <button id="logout" class="ghost small hidden">Log out</button></div></header>
<main>
<div id="msg"></div>

<section id="auth" class="card hidden">
<h2 id="authTitle">Log in</h2>
<div id="bootstrapFields" class="hidden">
<label>Workspace / company name</label><input id="wsName" placeholder="Acme Inc">
<label>Your name</label><input id="myName" placeholder="Alex Admin"></div>
<label>Email</label><input id="email" type="email" autocomplete="username">
<label>Password (min. 10 characters)</label><input id="password" type="password" autocomplete="current-password">
<button id="authBtn">Log in</button>
<p class="muted" id="authHint"></p>
</section>

<div id="app" class="hidden" style="display:grid;gap:20px">
<section class="card"><h2>Dashboard</h2><div class="stats" id="stats"></div>
<p class="muted" id="auditLine"></p></section>

<div class="grid">
<section class="card"><h2>New offboarding case</h2>
<label>Person name</label><input id="pName">
<label>Work email</label><input id="pEmail" type="email">
<label>Department</label><input id="pDept">
<label>Manager</label><input id="pManager">
<label>Departure type</label><select id="pType">
<option>resignation</option><option>termination</option><option>contract_end</option>
<option>transfer</option><option>retirement</option><option>other</option></select>
<label>Last working day</label><input id="pLast" type="date">
<label>Systems they can access</label><div class="checks" id="sysChecks"></div>
<button id="createCase">Create case &amp; generate tasks</button></section>

<section class="card"><h2>Systems catalog</h2>
<div id="sysList"></div>
<h2 style="margin-top:18px">Add system</h2>
<label>Name</label><input id="sName" placeholder="GitHub">
<label>Risk</label><select id="sRisk"><option>critical</option><option>high</option>
<option selected>medium</option><option>low</option></select>
<label>Owner team</label><input id="sTeam" value="IT">
<label style="display:flex;gap:8px;align-items:center;margin:6px 0 10px"><input type="checkbox" id="sRotate" style="width:auto;margin:0"> Shared secrets must be rotated</label>
<label>Revocation instructions</label><textarea id="sInstr" rows="2"></textarea>
<button id="createSystem">Add system</button></section>
</div>

<section class="card"><h2>Cases</h2><div id="caseList"></div></section>
<section class="card hidden" id="caseDetail"></section>
</div>
</main>
<script>
const $=id=>document.getElementById(id);
let bootstrapped=true, systems=[];
async function api(method,path,data){
  const r=await fetch(path,{method,headers:{"Content-Type":"application/json","X-LeaverOps-Request":"1"},
    body:data?JSON.stringify(data):undefined});
  const j=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.error||("HTTP "+r.status));
  return j;
}
function show(e){$("msg").textContent=e?String(e.message||e):""}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}

async function boot(){
  try{const me=await api("GET","/api/v1/me");enter(me.user)}
  catch(e){
    // /me fails when logged out; probe bootstrap state via a failed login shape is
    // unreliable, so default to login and offer first-run setup below.
    $("auth").classList.remove("hidden");
    $("authHint").innerHTML='First run on a fresh database? <a href="#" id="toBootstrap" style="color:var(--accent)">Create the workspace</a> · Demo: run <code>leaverops demo</code>';
    $("toBootstrap").onclick=ev=>{ev.preventDefault();bootstrapped=false;
      $("bootstrapFields").classList.remove("hidden");$("authTitle").textContent="Create workspace";
      $("authBtn").textContent="Create workspace & owner account"};
  }
}
function enter(user){
  $("auth").classList.add("hidden");$("app").classList.remove("hidden");
  $("logout").classList.remove("hidden");
  $("who").textContent=user.email+" · "+user.role;show("");
  refresh();
}
$("authBtn").onclick=async()=>{try{
  const data={email:$("email").value,password:$("password").value};
  const r=bootstrapped?await api("POST","/api/v1/login",data)
    :await api("POST","/api/v1/bootstrap",{...data,workspace_name:$("wsName").value,name:$("myName").value});
  enter(r.user);
}catch(e){show(e)}};
$("logout").onclick=async()=>{await api("POST","/api/v1/logout",{});location.reload()};

async function refresh(){
  const [dash,sys,cases]=await Promise.all([
    api("GET","/api/v1/dashboard"),api("GET","/api/v1/systems"),api("GET","/api/v1/cases")]);
  systems=sys.systems;
  $("stats").innerHTML=[["Open cases",dash.open_cases],["Open tasks",dash.open_tasks],
    ["Overdue tasks",dash.overdue_tasks],["Overdue critical",dash.overdue_critical],
    ["Systems tracked",dash.systems],["Completed cases",dash.completed_cases]]
    .map(([k,v])=>`<div class="stat"><b>${v}</b><small>${k}</small></div>`).join("");
  $("auditLine").textContent=dash.audit.ok
    ?`Audit chain verified: ${dash.audit.entries} entries, head ${String(dash.audit.head).slice(0,16)}…`
    :`⚠ Audit chain BROKEN at entry ${dash.audit.broken_at}`;
  $("sysChecks").innerHTML=systems.map(s=>
    `<label><input type="checkbox" value="${s.id}" checked> ${esc(s.name)} <span class="badge ${s.risk}">${s.risk}</span></label>`).join("")
    ||'<span class="muted">Add systems first →</span>';
  $("sysList").innerHTML="<table><tr><th>System</th><th>Risk</th><th>Owner</th><th>Rotate?</th></tr>"+
    systems.map(s=>`<tr><td>${esc(s.name)}</td><td><span class="badge ${s.risk}">${s.risk}</span></td><td>${esc(s.owner_team)}</td><td>${s.rotate_secrets?"yes":"—"}</td></tr>`).join("")+"</table>";
  $("caseList").innerHTML="<table><tr><th>Person</th><th>Last day</th><th>Status</th><th>Progress</th><th>Risk</th><th>Overdue</th><th></th></tr>"+
    cases.cases.map(c=>`<tr><td>${esc(c.person_name)}<div class="muted">${esc(c.department)}</div></td>
      <td>${esc(c.last_day)}</td><td>${esc(c.status)}</td><td>${c.progress.done}/${c.progress.total} (${c.progress.percent}%)</td>
      <td><b>${c.risk_score}</b></td><td class="${c.overdue_tasks?"overdue":""}">${c.overdue_tasks}</td>
      <td><button class="ghost small" onclick="openCase(${c.id})">Open</button></td></tr>`).join("")+"</table>"
    +'<p class="muted"><a href="/api/v1/export/cases.csv" style="color:var(--accent)">Export cases CSV</a></p>';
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
  const c=await api("GET","/api/v1/cases/"+id);
  const el=$("caseDetail");el.classList.remove("hidden");
  el.innerHTML=`<h2>${esc(c.person_name)} — ${esc(c.status)} · risk ${c.risk_score} · ${c.progress.percent}%</h2>
  <p class="muted">Last day ${esc(c.last_day)} · ${esc(c.departure_type)} · manager ${esc(c.manager)||"—"}
  · <a style="color:var(--accent)" href="/api/v1/cases/${c.id}/evidence.json">Download evidence pack (JSON)</a></p>
  <table><tr><th>#</th><th>Task</th><th>Risk</th><th>Owner</th><th>Due</th><th>Status</th><th>Action</th></tr>`+
  c.tasks.map((t,i)=>`<tr><td>${i+1}</td><td>${esc(t.title)}${t.evidence?`<div class="muted">Evidence: ${esc(t.evidence)}</div>`:""}
    ${t.waiver_reason?`<div class="muted">Waived: ${esc(t.waiver_reason)}</div>`:""}</td>
    <td><span class="badge ${t.risk}">${t.risk}</span></td><td>${esc(t.owner_team)}</td>
    <td class="${t.overdue?"overdue":""}">${esc(t.due_at.slice(0,16).replace("T"," "))}${t.overdue?" ⚠":""}</td>
    <td class="${t.status}">${t.status}</td>
    <td>${c.status==="open"&&!["done","waived"].includes(t.status)?
      `<button class="small" onclick="closeTask(${t.id},${c.id})">Done</button>
       <button class="ghost small" onclick="waiveTask(${t.id},${c.id})">Waive</button>`:""}</td></tr>`).join("")+
  `</table>${c.status==="open"?`<p><button onclick="completeCase(${c.id})">Complete case</button></p>`:""}`;
  el.scrollIntoView({behavior:"smooth"});
}
async function closeTask(taskId,caseId){
  const evidence=prompt("Evidence (ticket link / who verified). Required for critical & high tasks:","");
  if(evidence===null)return;
  try{await api("POST",`/api/v1/tasks/${taskId}/transition`,{status:"done",evidence});
    await refresh();openCase(caseId);}catch(e){show(e)}
}
async function waiveTask(taskId,caseId){
  const reason=prompt("Waiver reason (admin only, recorded in audit log):","");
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
