import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "passport"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from assign import assign_verifier, assignment_seed, eligible_verifiers

CANDS = [
    {"agent_id": "agent.worker", "score": 90, "verified_tasks": 9},
    {"agent_id": "agent.a", "score": 80, "verified_tasks": 8},
    {"agent_id": "agent.b", "score": 64, "verified_tasks": 3},
    {"agent_id": "agent.c", "score": 59, "verified_tasks": 3},
    {"agent_id": "agent.new", "score": 50, "verified_tasks": 0},
    {"agent_id": "agent.revoked", "score": 99, "verified_tasks": 9, "revoked": True},
    {"agent_id": "agent.low", "score": 52, "verified_tasks": 5},
]

class TestAssign(unittest.TestCase):
    def test_deterministic(self):
        a1, s1, r1 = assign_verifier("task-1", "agent.worker", CANDS, "root123", "res456")
        a2, s2, r2 = assign_verifier("task-1", "agent.worker", list(reversed(CANDS)), "root123", "res456")
        self.assertEqual(a1["agent_id"], a2["agent_id"]); self.assertEqual(s1, s2); self.assertEqual(r1, r2)

    def test_worker_and_ineligible_excluded(self):
        _, _, ranked = assign_verifier("task-1", "agent.worker", CANDS, "root")
        self.assertEqual(set(ranked), {"agent.a", "agent.b", "agent.c"})

    def test_submitter_excluded(self):
        pool = eligible_verifiers(CANDS, "agent.worker", submitter="agent.a")
        self.assertNotIn("agent.a", [c["agent_id"] for c in pool])

    def test_seed_changes_with_result_and_root(self):
        self.assertNotEqual(assignment_seed("t", "r1", "x"), assignment_seed("t", "r2", "x"))
        self.assertNotEqual(assignment_seed("t", "r", "x1"), assignment_seed("t", "r", "x2"))

    def test_no_eligible_fails_closed(self):
        assigned, _, ranked = assign_verifier("t", "agent.worker",
            [{"agent_id": "agent.worker", "score": 90, "verified_tasks": 9}], "root")
        self.assertIsNone(assigned); self.assertEqual(ranked, [])

    def test_distribution_not_always_same(self):
        picks = {assign_verifier(f"task-{i}", "agent.worker", CANDS, "root")[0]["agent_id"]
                 for i in range(30)}
        self.assertGreater(len(picks), 1)

    def test_endpoint(self):
        from rest import VAPApplication
        app = VAPApplication()
        code, body = app.dispatch("GET", "/v1/assign-verifier",
            {"task_id": ["task-demo"], "worker": ["agent.muse"]}, {})
        self.assertEqual(code, 200)
        self.assertNotEqual(body["assigned_verifier"], "agent.muse")
        self.assertIn(body["assigned_verifier"], body["eligible"])
        self.assertTrue(body["ledger_root"])
        code2, _ = app.dispatch("GET", "/v1/assign-verifier", {}, {})
        self.assertEqual(code2, 400)
        app.close()

if __name__ == "__main__":
    unittest.main()
