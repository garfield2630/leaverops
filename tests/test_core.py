import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from leaverops.core import DomainError, Store, seed_demo  # noqa: E402


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        owner = self.store.bootstrap("Acme", "owner@acme.test", "Owner",
                                     "correct-horse-10")
        self.owner = {"workspace_id": owner["workspace_id"],
                      "email": owner["email"], "role": "owner"}
        self.github = self.store.create_system(self.owner, {
            "name": "GitHub", "risk": "critical", "owner_team": "Engineering",
            "rotate_secrets": True})
        self.slack = self.store.create_system(self.owner, {
            "name": "Slack", "risk": "high", "owner_team": "IT"})

    def make_case(self, last_day="2099-01-31"):
        return self.store.create_case(self.owner, {
            "person_name": "Alex", "person_email": "alex@acme.test",
            "department": "Engineering", "manager": "Sam",
            "last_day": last_day,
            "system_ids": [self.github["id"], self.slack["id"]]})

    def test_bootstrap_only_once_and_password_rules(self):
        with self.assertRaises(DomainError):
            self.store.bootstrap("Other", "x@x.test", "X", "correct-horse-10")
        self.assertIsNone(self.store.authenticate("owner@acme.test", "wrong-password"))
        self.assertIsNotNone(
            self.store.authenticate("owner@acme.test", "correct-horse-10"))

    def test_case_task_order_is_safe(self):
        case = self.make_case()
        kinds = [t["kind"] for t in case["tasks"]]
        # Ownership transfer before any removal; rotation after removal.
        self.assertLess(kinds.index("ownership_transfer"), kinds.index("revoke_access"))
        self.assertLess(kinds.index("revoke_access"), kinds.index("rotate_secrets"))
        self.assertEqual(kinds[-1], "verification")
        # Only GitHub asked for secret rotation.
        rotations = [t for t in case["tasks"] if t["kind"] == "rotate_secrets"]
        self.assertEqual(len(rotations), 1)
        self.assertIn("GitHub", rotations[0]["title"])

    def test_critical_task_needs_evidence(self):
        case = self.make_case()
        critical = next(t for t in case["tasks"] if t["risk"] == "critical")
        with self.assertRaises(DomainError):
            self.store.transition_task(self.owner, critical["id"], "done")
        done = self.store.transition_task(
            self.owner, critical["id"], "done", evidence="ticket IT-123, verified by Sam")
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["completed_by"], "owner@acme.test")

    def test_waiver_is_admin_only_with_reason(self):
        case = self.make_case()
        task = case["tasks"][0]
        operator = dict(self.owner, role="operator", email="op@acme.test")
        with self.assertRaises(DomainError):
            self.store.transition_task(operator, task["id"], "waived",
                                       waiver_reason="not applicable")
        with self.assertRaises(DomainError):
            self.store.transition_task(self.owner, task["id"], "waived")
        waived = self.store.transition_task(
            self.owner, task["id"], "waived", waiver_reason="no assets issued")
        self.assertEqual(waived["status"], "waived")

    def test_auditor_cannot_write_and_tenant_isolation(self):
        auditor = dict(self.owner, role="auditor", email="audit@acme.test")
        with self.assertRaises(DomainError):
            self.store.create_system(auditor, {"name": "Nope"})
        case = self.make_case()
        self.assertIsNone(self.store.get_case(9999, case["id"]))

    def test_complete_case_blocked_until_tasks_closed(self):
        case = self.make_case()
        with self.assertRaises(DomainError):
            self.store.complete_case(self.owner, case["id"])
        for task in case["tasks"]:
            self.store.transition_task(self.owner, task["id"], "done",
                                       evidence="verified")
        completed = self.store.complete_case(self.owner, case["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["progress"]["percent"], 100)

    def test_final_verification_waits_for_all_other_tasks(self):
        case = self.make_case()
        verification = case["tasks"][-1]
        self.assertEqual(verification["kind"], "verification")
        # Cannot close while prerequisites are pending, by done or waiver.
        with self.assertRaises(DomainError):
            self.store.transition_task(self.owner, verification["id"], "done",
                                       evidence="checked")
        with self.assertRaises(DomainError):
            self.store.transition_task(self.owner, verification["id"], "waived",
                                       waiver_reason="skip")
        # Other tasks stay parallel: urgent removal can close first.
        revoke = next(t for t in case["tasks"] if t["kind"] == "revoke_access")
        self.store.transition_task(self.owner, revoke["id"], "done",
                                   evidence="removed")
        for task in case["tasks"][:-1]:
            if task["id"] != revoke["id"]:
                self.store.transition_task(self.owner, task["id"], "done",
                                           evidence="verified")
        done = self.store.transition_task(self.owner, verification["id"],
                                          "done", evidence="re-checked")
        self.assertEqual(done["status"], "done")
        # A prerequisite cannot reopen under a closed verification.
        with self.assertRaises(DomainError):
            self.store.transition_task(self.owner, revoke["id"], "pending")
        # Reopen verification first, then the prerequisite may reopen.
        self.store.transition_task(self.owner, verification["id"], "pending")
        reopened = self.store.transition_task(self.owner, revoke["id"], "pending")
        self.assertEqual(reopened["status"], "pending")

    def test_cross_workspace_access_is_denied(self):
        case = self.make_case()
        other = dict(self.owner, workspace_id=9999, email="other@other.test")
        self.assertIsNone(self.store.get_case(9999, case["id"]))
        self.assertIsNone(self.store.get_system(9999, self.github["id"]))
        with self.assertRaises(DomainError):
            self.store.transition_task(other, case["tasks"][0]["id"], "done",
                                       evidence="x")
        with self.assertRaises(DomainError):
            self.store.complete_case(other, case["id"])
        with self.assertRaises(DomainError):
            self.store.create_case(other, {
                "person_name": "Mallory", "last_day": "2099-01-31",
                "system_ids": [self.github["id"]]})

    def test_admin_cannot_mint_admins_and_input_validation(self):
        admin = dict(self.owner, role="admin", email="admin@acme.test")
        with self.assertRaises(DomainError):
            self.store.create_user(admin, "new-admin@acme.test", "New",
                                   "admin", "correct-horse-10")
        created = self.store.create_user(admin, "op@acme.test", "Op",
                                         "operator", "correct-horse-10")
        self.assertEqual(created["role"], "operator")
        with self.assertRaises(DomainError):
            self.store.create_api_key(self.owner, "bad", ["root"])
        with self.assertRaises(DomainError):
            self.store.create_api_key(self.owner, "empty", [])
        with self.assertRaises(DomainError):
            self.store.create_webhook(self.owner, "https://example.com/hook",
                                      "task.overdue")
        with self.assertRaises(DomainError):
            self.store.create_case(self.owner, {
                "person_name": "Alex", "last_day": "2099-01-31",
                "system_ids": ["not-an-id"]})
        deduped = self.store.create_case(self.owner, {
            "person_name": "Alex", "last_day": "2099-01-31",
            "system_ids": [self.github["id"], self.github["id"]]})
        revokes = [t for t in deduped["tasks"] if t["kind"] == "revoke_access"]
        self.assertEqual(len(revokes), 1)

    def test_case_terminal_state_and_ambiguous_email_login(self):
        case = self.make_case()
        cancelled = self.store.cancel_case(self.owner, case["id"], "duplicate")
        self.assertEqual(cancelled["status"], "cancelled")
        with self.assertRaises(DomainError):
            self.store.cancel_case(self.owner, case["id"])
        with self.assertRaises(DomainError):
            self.store.complete_case(self.owner, case["id"])
        # Same email + password in a second workspace: login must not guess.
        self.store.conn.execute(
            "INSERT INTO workspaces(id,name,slug,created_at) VALUES(99,'Beta','beta',?)",
            ("2026-12-29T00:00:00+00:00",))
        from leaverops.core import hash_password
        self.store.conn.execute(
            "INSERT INTO users(workspace_id,email,name,role,password_hash,created_at)"
            " VALUES(99,'owner@acme.test','Owner2','owner',?,?)",
            (hash_password("correct-horse-10"), "2026-12-29T00:00:00+00:00"))
        self.store.conn.commit()
        with self.assertRaises(DomainError):
            self.store.authenticate("owner@acme.test", "correct-horse-10")
        user = self.store.authenticate("owner@acme.test", "correct-horse-10",
                                       "beta")
        self.assertEqual(user["workspace_slug"], "beta")

    def test_overdue_and_risk_score(self):
        case = self.make_case(last_day="2020-01-01")
        self.assertTrue(all(t["overdue"] for t in case["tasks"]))
        self.assertEqual(case["risk_score"], 100)
        dash = self.store.dashboard(self.owner["workspace_id"])
        self.assertEqual(dash["overdue_tasks"], len(case["tasks"]))
        self.assertGreater(dash["overdue_critical"], 0)

    def test_audit_chain_detects_tampering(self):
        self.make_case()
        ws = self.owner["workspace_id"]
        self.assertTrue(self.store.verify_audit(ws)["ok"])
        # Simulate an attacker editing history directly in the database.
        self.store.conn.execute(
            "UPDATE audit SET detail='{}' WHERE id=(SELECT MAX(id) FROM audit)")
        self.store.conn.commit()
        result = self.store.verify_audit(ws)
        self.assertFalse(result["ok"])
        self.assertIn("broken_at", result)

    def test_api_key_scopes_and_revocation(self):
        created = self.store.create_api_key(self.owner, "hris-sync", ["read", "write"])
        actor = self.store.actor_for_api_key(created["key"])
        self.assertEqual(actor["role"], "operator")
        self.store.revoke_api_key(self.owner, created["id"])
        self.assertIsNone(self.store.actor_for_api_key(created["key"]))

    def test_csv_import_skips_duplicates(self):
        result = self.store.import_systems_csv(self.owner, [
            {"name": "GitHub", "risk": "critical"},
            {"name": "Notion", "risk": "medium", "rotate_secrets": "yes"},
        ])
        self.assertEqual(result["created"], 1)
        self.assertEqual(len(result["skipped"]), 1)

    def test_demo_seed(self):
        store = Store(":memory:")
        result = seed_demo(store)
        self.assertEqual(result["systems"], 8)
        self.assertGreater(result["tasks"], 10)
        with self.assertRaises(DomainError):
            seed_demo(store)


if __name__ == "__main__":
    unittest.main()
