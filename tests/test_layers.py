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
    def mv(self, rows):
        return layers_view(rows, "agent.a")["model_version_reputation"]
    def ve(self, task, version, score=None, **kw):
        d = e(task=task, model_version=version, model_version_confirmed_by="agent.b")
        d.update(kw)
        if score is not None:
            d["result_score"] = score
        return d
    def test_model_version_empty_no_evidence(self):
        v = self.mv([])
        self.assertEqual((v["state"], v["current_version"], v["versions"]),
                         ("no_evidence", None, []))
    def test_model_version_unversioned_historical(self):
        v = self.mv([e(task="t1"), e(task="t2")])
        self.assertEqual((v["state"], v["unversioned_verified_records"]),
                         ("no_evidence", 2))
    def test_model_version_unconfirmed_ignored(self):
        v = self.mv([e(model_version="model-v1", result_score=90)])
        self.assertEqual((v["state"], v["unversioned_verified_records"]),
                         ("no_evidence", 1))
    def test_model_version_root_and_child_prior(self):
        rows = [self.ve(f"t{i}", "model-v1", 90) for i in range(5)]
        rows.append(self.ve("t9", "model-v2", outcome="not_checked"))
        v = self.mv(rows)
        self.assertEqual(v["current_version"], "model-v2")
        self.assertEqual(v["versions"][0]["state"], "established")
        # parent effective (150+450)/8=75 -> child prior 50+0.7*25=67.5
        self.assertEqual(v["versions"][1]["inherited_prior"], 67.5)
        self.assertEqual(v["versions"][1]["state"], "inherited_only")
    def test_model_version_weak_parent_cap(self):
        rows = [self.ve("t1", "model-v1", 0), self.ve("t2", "model-v2", outcome="not_checked")]
        v = self.mv(rows)
        # parent effective 150/4=37.5 -> prior min(41.25, 42.5)=41.25
        self.assertEqual(v["versions"][1]["inherited_prior"], 41.25)
    def test_model_version_missing_result_score_unscored(self):
        v = self.mv([self.ve("t1", "model-v1")])
        self.assertEqual(v["versions"][0]["state"], "unscored")
        self.assertIsNone(v["versions"][0]["effective_score"])
    def test_model_version_case_variant_same_version(self):
        v = self.mv([self.ve("t1", "Model-V1", 80), self.ve("t2", " model-v1 ", 80)])
        self.assertEqual(len(v["versions"]), 1)
        self.assertEqual(v["versions"][0]["passes"], 2)
    def test_model_version_format_char_rejected(self):
        v = self.mv([self.ve("t1", "model\u200bv1", 80)])
        self.assertEqual(v["state"], "no_evidence")
    def test_model_version_self_verify_ignored(self):
        v = self.mv([self.ve("t1", "model-v1", 80, verifier="AGENT.A",
                             model_version_confirmed_by="AGENT.A")])
        self.assertEqual(v["state"], "no_evidence")
    def test_model_version_churn_does_not_compound(self):
        rows = [self.ve("t1", "model-v1", 0)]
        rows += [self.ve(f"t{i}", f"model-v{i}", outcome="not_checked")
                 for i in range(2, 8)]
        v = self.mv(rows)
        self.assertEqual(v["versions"][1]["state"], "inherited_only")
        self.assertEqual(v["versions"][2]["state"], "unscored")
        self.assertIsNone(v["versions"][-1]["effective_score"])
    def test_model_version_mixed_type_verifier_no_crash(self):
        rows = [self.ve("t1", "model-v1", 80),
                self.ve("t2", "model-v1", 80, verifier=123,
                        model_version_confirmed_by=123)]
        self.assertEqual(self.mv(rows)["versions"][0]["distinct_verifiers"], 2)
    def test_matrix_mixed_type_verifier_no_crash(self):
        rows = [e(task="t1", task_type="code", task_type_confirmed_by="agent.b"),
                e(task="t2", task_type="code", verifier=123,
                  task_type_confirmed_by=123)]
        cell = layers_view(rows, "agent.a")["task_type_matrix"]["categories"][0]
        self.assertEqual(cell["distinct_verifiers"], 2)
    def test_unhashable_task_id_no_crash(self):
        v = layers_view([e(task=["x"]), e(task={"a": 1})], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 2)

if __name__ == "__main__":
    unittest.main()
