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
