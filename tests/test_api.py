import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from leaverops.app import App  # noqa: E402
from leaverops.core import Store  # noqa: E402


class FakeHeaders(dict):
    def get(self, key, default=""):
        return super().get(key, default)


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.app = App(Store(":memory:"))

    def call(self, method, path, data=None, headers=None):
        body = json.dumps(data).encode() if data is not None else b""
        status, _, raw, extra = self.app.handle(
            method, path, {}, FakeHeaders(headers or {}), body, "127.0.0.1")
        return status, json.loads(raw or b"{}"), extra

    def test_full_flow(self):
        status, payload, extra = self.call("POST", "/api/v1/bootstrap", {
            "workspace_name": "Acme", "email": "owner@acme.test",
            "name": "Owner", "password": "correct-horse-10"})
        self.assertEqual(status, 200)
        cookie = extra["Set-Cookie"].split(";")[0]
        auth = {"Cookie": cookie, "X-LeaverOps-Request": "1"}

        # CSRF barrier: cookie mutation without the custom header is refused.
        status, _, _ = self.call("POST", "/api/v1/systems",
                                 {"name": "GitHub"}, {"Cookie": cookie})
        self.assertEqual(status, 403)

        status, system, _ = self.call("POST", "/api/v1/systems", {
            "name": "GitHub", "risk": "critical", "rotate_secrets": True}, auth)
        self.assertEqual(status, 201)

        status, case, _ = self.call("POST", "/api/v1/cases", {
            "person_name": "Alex", "last_day": "2099-01-31",
            "system_ids": [system["id"]]}, auth)
        self.assertEqual(status, 201)
        self.assertGreater(len(case["tasks"]), 5)

        task = case["tasks"][0]
        status, payload, _ = self.call(
            "POST", f"/api/v1/tasks/{task['id']}/transition",
            {"status": "done"}, auth)
        self.assertEqual(status, 400)  # high-risk task needs evidence

        status, dash, _ = self.call("GET", "/api/v1/dashboard", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(dash["open_cases"], 1)
        self.assertTrue(dash["audit"]["ok"])

    def test_chinese_ui_and_verification_dependency_over_http(self):
        status, _, raw, _ = self.app.handle(
            "GET", "/", {}, FakeHeaders(), b"", "127.0.0.1")
        self.assertEqual(status, 200)
        html = raw.decode()
        self.assertIn("中文", html)
        self.assertIn("新建离职案例", html)
        self.assertIn("最终核验", html)
        self.assertIn("leaverops-lang", html)

        _, _, extra = self.call("POST", "/api/v1/bootstrap", {
            "workspace_name": "Acme", "email": "owner@acme.test",
            "name": "Owner", "password": "correct-horse-10"})
        auth = {"Cookie": extra["Set-Cookie"].split(";")[0],
                "X-LeaverOps-Request": "1"}
        _, case, _ = self.call("POST", "/api/v1/cases", {
            "person_name": "Alex", "last_day": "2099-01-31",
            "system_ids": []}, auth)
        verification = case["tasks"][-1]
        self.assertEqual(verification["kind"], "verification")
        self.assertEqual(verification["blocked_by_open_tasks"],
                         len(case["tasks"]) - 1)
        status, payload, _ = self.call(
            "POST", f"/api/v1/tasks/{verification['id']}/transition",
            {"status": "done", "evidence": "checked"}, auth)
        self.assertEqual(status, 409)
        self.assertIn("final verification cannot close", payload["error"])

    def test_malformed_requests_get_json_errors(self):
        status, _, raw, _ = self.app.handle(
            "POST", "/api/v1/login", {}, FakeHeaders(), b"{not json",
            "127.0.0.1")
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(raw))
        status, payload, _ = self.call("GET", "/api/v1/nope")
        self.assertEqual(status, 404)
        self.assertIn("error", payload)

    def test_unauthenticated_and_health(self):
        status, _, _ = self.call("GET", "/api/v1/dashboard")
        self.assertEqual(status, 401)
        status, payload, _ = self.call("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])


if __name__ == "__main__":
    unittest.main()
