import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from layers import layers_view

def e(worker="agent.a", verifier="agent.b", outcome="verified", task="t1", **kw):
    d = {"worker": worker, "verifier": verifier, "outcome": outcome, "task_id": task}
    d.update(kw); return d

class Layers(unittest.TestCase):
    def test_empty_no_evidence(self):
        v = layers_view([], "agent.a")
        self.assertTrue(all(c["score"] is None for c in v["task_type_matrix"]["categories"]))
        self.assertIsNone(v["failure_receipts"]["fail_rate"])
        self.assertEqual(v["auditor_reputation"]["tier"], "unproven")
        self.assertFalse(v["affects_reputation_score"])
    def test_untyped_unclassified(self):
        v = layers_view([e()], "agent.a")
        self.assertEqual(v["task_type_matrix"]["unclassified_verified_records"], 1)
        self.assertEqual(v["failure_receipts"]["verified_passes"], 1)
    def test_self_verify_ignored(self):
        v = layers_view([e(verifier="agent.a")], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 0)
    def test_typed_confirmed_scores(self):
        rows = [e(task=f"t{i}", task_type="code", task_type_confirmed_by="agent.b") for i in range(3)]
        rows[2]["verifier"] = "agent.c"; rows[2]["task_type_confirmed_by"] = "agent.c"
        cell = layers_view(rows, "agent.a")["task_type_matrix"]["categories"][0]
        self.assertEqual(cell["state"], "established"); self.assertGreater(cell["score"], 50)
    def test_typed_unconfirmed_ignored(self):
        v = layers_view([e(task_type="code")], "agent.a")
        self.assertEqual(v["task_type_matrix"]["categories"][0]["passes"], 0)
    def test_fail_and_not_checked(self):
        v = layers_view([e(task="t1"), e(task="t2", outcome="failed", failure_reason="late"),
                         e(task="t3", outcome="not_checked")], "agent.a")["failure_receipts"]
        self.assertEqual((v["fails"], v["not_checked"], v["fail_rate"]), (1, 1, 0.5))
    def test_duplicate_task_once(self):
        v = layers_view([e(), e()], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 1)
    def test_auditor_unreviewed_no_score(self):
        v = layers_view([e()], "agent.b")["auditor_reputation"]
        self.assertEqual((v["verdicts"], v["reviewed_verdicts"], v["score"]), (1, 0, None))
    def test_auditor_reviewed(self):
        rows = [e(task=f"t{i}", review_outcome="upheld", reviewed_by="agent.z") for i in range(5)]
        v = layers_view(rows, "agent.b")["auditor_reputation"]
        self.assertEqual(v["tier"], "provisional"); self.assertGreater(v["score"], 70)
    def test_auditor_self_review_ignored(self):
        v = layers_view([e(review_outcome="upheld", reviewed_by="agent.b")], "agent.b")
        self.assertEqual(v["auditor_reputation"]["reviewed_verdicts"], 0)

if __name__ == "__main__":
    unittest.main()
