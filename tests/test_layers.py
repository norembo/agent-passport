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

    def pp(self, rows):
        return layers_view(rows, "agent.a")["portability_proof"]
    def pe(self, task="t1", score=90, **kw):
        d = e(task=task, result_score=score,
              result_score_confirmed_by="agent.b",
              evidence_hash="a" * 64, evidence_hash_confirmed_by="agent.b",
              date="2026-12-20T10:00:00Z")
        d.update(kw); return d
    def test_portability_empty_insufficient_data(self):
        v = self.pp([])
        self.assertEqual((v["state"], v["score_label"], v["export_score"]),
                         ("no_evidence", "insufficient-data", None))
        self.assertFalse(v["signed_package_available"])
    def test_portability_historical_not_exportable(self):
        v = self.pp([e(task="t1"), e(task="t2")])
        self.assertEqual((v["state"], v["completeness"], v["export_score"]),
                         ("not_ready", "partial", None))
        self.assertEqual(v["missing_fields"]["result_score"], 2)
        self.assertEqual(v["missing_fields"]["evidence_hash"], 2)
        self.assertEqual(v["not_exportable_records"], 2)
    def test_portability_full_ready_unsigned(self):
        rows = [self.pe(f"t{i}", evidence_hash=f"{i:064x}") for i in range(3)]
        v = self.pp(rows)
        self.assertEqual((v["state"], v["completeness"], v["score_label"]),
                         ("ready_unsigned", "full", "full"))
        # (150 + 270) / 6 = 70
        self.assertEqual(v["export_score"], 70.0)
        self.assertFalse(v["signed_package_available"])
    def test_portability_partial_labelled(self):
        v = self.pp([self.pe("t1"), e(task="t2")])
        self.assertEqual((v["state"], v["score_label"]), ("partial", "partial"))
        self.assertEqual(v["exportable_verified_records"], 1)
    def test_portability_failure_cannot_raise_score(self):
        rows = [self.pe("t1", score=0),
                self.pe("t2", score=40, outcome="failed",
                        failure_reason="late", evidence_hash="b" * 64)]
        v = self.pp(rows)
        # base (150+0)/4=37.5; failure capped to base -> (150+0+37.5)/5=37.5
        self.assertEqual(v["export_score"], 37.5)
        self.assertEqual(v["exportable_failure_records"], 1)
    def test_portability_failure_over_40_not_exportable(self):
        v = self.pp([self.pe("t1", score=90, outcome="failed",
                             failure_reason="late")])
        self.assertEqual(v["exportable_failure_records"], 0)
        self.assertEqual(v["missing_fields"]["result_score"], 1)
    def test_portability_duplicate_evidence_rejected(self):
        v = self.pp([self.pe("t1"), self.pe("t2")])
        self.assertEqual(v["exportable_verified_records"], 1)
        self.assertEqual(v["duplicate_evidence_hash_records"], 1)
    def test_portability_case_variant_task_not_both_exportable(self):
        v = self.pp([self.pe("Task1"), self.pe("task1", evidence_hash="b" * 64)])
        self.assertEqual(v["exportable_verified_records"], 1)
    def test_portability_self_verify_and_not_checked_ignored(self):
        v = self.pp([self.pe("t1", verifier="agent.a"),
                     self.pe("t2", outcome="not_checked",
                             evidence_hash="b" * 64)])
        self.assertEqual(v["total_verified_records"], 0)
        self.assertEqual(v["not_checked_records"], 1)
        self.assertEqual(v["score_label"], "insufficient-data")
    def test_portability_bad_date_and_lookalike_verifier(self):
        v = self.pp([self.pe("t1", date="2026-02-30T10:00:00Z"),
                     self.pe("t2", verifier="agent.b\u200b",
                             evidence_hash="b" * 64)])
        self.assertEqual(v["exportable_verified_records"], 0)
        self.assertEqual(v["missing_fields"]["date"], 1)
        self.assertEqual(v["missing_fields"]["verifier"], 1)
    def test_portability_unhashable_task_no_crash(self):
        v = self.pp([e(task=["x"]), e(task={"a": 1})])
        self.assertEqual(v["total_verified_records"], 2)
        self.assertEqual(v["missing_fields"]["task_id"], 2)

    def test_portability_unconfirmed_score_not_exportable(self):
        for confirmer in (None, "agent.a", "agent.z"):
            row = self.pe("t1")
            if confirmer is None:
                del row["result_score_confirmed_by"]
            else:
                row["result_score_confirmed_by"] = confirmer
            v = self.pp([row])
            self.assertEqual(v["exportable_verified_records"], 0)
            self.assertIsNone(v["export_score"])
    def test_portability_unconfirmed_evidence_not_exportable(self):
        row = self.pe("t1"); del row["evidence_hash_confirmed_by"]
        self.assertEqual(self.pp([row])["exportable_verified_records"], 0)
    def test_portability_future_date_not_exportable(self):
        v = self.pp([self.pe("t1", date="2999-01-01T00:00:00Z")])
        self.assertEqual(v["exportable_verified_records"], 0)
        self.assertEqual(v["missing_fields"]["date"], 1)
    def test_portability_duplicate_task_forces_partial(self):
        rows = [self.pe("t1"),
                self.pe("t1", score=10, outcome="failed",
                        failure_reason="late", evidence_hash="b" * 64)]
        v = self.pp(rows)
        self.assertEqual(v["duplicate_records"], 1)
        self.assertEqual(v["completeness"], "partial")
        self.assertNotEqual(v["state"], "ready_unsigned")
    def test_portability_missing_task_ids_do_not_dedup(self):
        rows = [e(task=None, outcome="failed", failure_reason="late"),
                e(task=None, outcome="failed", failure_reason="late")]
        v = self.pp(rows)
        self.assertEqual(v["total_failure_records"], 2)
        self.assertEqual(v["duplicate_records"], 0)
    def test_portability_huge_int_score_no_crash(self):
        v = self.pp([self.pe("t1", score=10 ** 400)])
        self.assertEqual(v["exportable_verified_records"], 0)
        self.assertIsNone(v["export_score"])
    def test_failure_reason_free_text_not_echoed(self):
        rows = [e(task="t1", outcome="failed",
                  failure_reason="private text here " + "x" * 10000)]
        reasons = layers_view(rows, "agent.a")["failure_receipts"]["fails_by_reason"]
        self.assertEqual(reasons, {"other": 1})


    def pr(self, rows, agent="agent.a"):
        return layers_view(rows, agent)["physical_work_receipt"]
    def re_(self, task="t1", rid="receipt-1", root=None, **kw):
        d = e(task=task, receipt_id=rid, receipt_confirmed_by="agent.b",
              receipt_evidence_root=root or "sha256:" + "a" * 64,
              receipt_not_checked_count=2)
        d.update(kw); return d
    def test_receipt_empty_no_evidence(self):
        v = self.pr([])
        self.assertEqual((v["state"], v["score"], v["confirmed_receipts"]),
                         ("no_evidence", None, 0))
        self.assertEqual(v["receipt_alone_reputation"], 0)
        self.assertTrue(v["requirements"]["not_checked_mandatory"])
        self.assertFalse(v["requirements"]["receipt_alone_gives_reputation"])
    def test_receipt_historical_records_no_evidence(self):
        v = self.pr([e(task="t1"), e(task="t2", outcome="failed",
                                     failure_reason="late")])
        self.assertEqual((v["state"], v["confirmed_receipts"],
                          v["unconfirmed_or_malformed_receipt_records"]),
                         ("no_evidence", 0, 0))
    def test_receipt_confirmed_pass_fail_not_checked(self):
        rows = [self.re_("t1", "r1", receipt_trust_tier="webauthn"),
                self.re_("t2", "r2", "sha256:" + "b" * 64,
                         outcome="failed", failure_reason="late"),
                self.re_("t3", "r3", "sha256:" + "c" * 64,
                         outcome="not_checked", verifier="agent.c",
                         receipt_confirmed_by="agent.c")]
        v = self.pr(rows)
        self.assertEqual((v["state"], v["confirmed_receipts"],
                          v["verified_passes"], v["fails"],
                          v["not_checked"], v["distinct_verifiers"]),
                         ("receipts_recorded", 3, 1, 1, 1, 2))
        self.assertEqual(v["by_trust_tier"]["webauthn"], 1)
        self.assertEqual(v["by_trust_tier"]["unspecified"], 2)
        self.assertIsNone(v["score"])
    def test_receipt_unconfirmed_by_verifier_ignored(self):
        for confirmer in (None, "agent.a", "agent.z"):
            row = self.re_()
            if confirmer is None:
                del row["receipt_confirmed_by"]
            else:
                row["receipt_confirmed_by"] = confirmer
            v = self.pr([row])
            self.assertEqual((v["state"], v["confirmed_receipts"],
                              v["unconfirmed_or_malformed_receipt_records"]),
                             ("no_evidence", 0, 1))
    def test_receipt_self_verify_ignored(self):
        v = self.pr([self.re_(verifier="AGENT.A",
                              receipt_confirmed_by="AGENT.A")])
        self.assertEqual(v["confirmed_receipts"], 0)
    def test_receipt_not_checked_mandatory(self):
        for bad in (None, 0, -1, 101, True, 1.5, "2", 10 ** 400):
            row = self.re_()
            if bad is None:
                del row["receipt_not_checked_count"]
            else:
                row["receipt_not_checked_count"] = bad
            self.assertEqual(self.pr([row])["confirmed_receipts"], 0, bad)
        self.assertEqual(self.pr([self.re_(receipt_not_checked_count=1)])
                         ["confirmed_receipts"], 1)
        self.assertEqual(self.pr([self.re_(receipt_not_checked_count=100)])
                         ["confirmed_receipts"], 1)
    def test_receipt_bad_id_or_root_ignored(self):
        for kw in ({"receipt_id": "r 1"}, {"receipt_id": "r\u200b1"},
                   {"receipt_id": "x" * 81}, {"receipt_id": ["r1"]},
                   {"receipt_evidence_root": "a" * 64},
                   {"receipt_evidence_root": "sha256:" + "A" * 64},
                   {"receipt_evidence_root": "sha256:" + "a" * 63},
                   {"receipt_trust_tier": "gold"}):
            self.assertEqual(self.pr([self.re_(**kw)])["confirmed_receipts"],
                             0, kw)
    def test_receipt_duplicate_id_root_task_once(self):
        rows = [self.re_("t1", "r1"),
                self.re_("t2", "R1", "sha256:" + "b" * 64),
                self.re_("t3", "r3"),
                self.re_("T1", "r4", "sha256:" + "d" * 64)]
        v = self.pr(rows)
        self.assertEqual((v["confirmed_receipts"],
                          v["duplicate_receipt_records"]), (1, 3))
    def test_receipt_malformed_first_does_not_block_valid(self):
        rows = [self.re_("t1", "r1", receipt_not_checked_count=0),
                self.re_("t1", "r1")]
        v = self.pr(rows)
        self.assertEqual((v["confirmed_receipts"],
                          v["unconfirmed_or_malformed_receipt_records"]),
                         (1, 1))
    def test_receipt_no_private_data_echoed(self):
        row = self.re_(outcome="failed",
                       failure_reason="private text here",
                       gps={"lat": 55.9, "lon": 21.0},
                       address="Secret street 1",
                       not_checked=["inside the wall cavity"])
        v = self.pr([row])
        self.assertEqual(v["fails"], 1)
        blob = repr(v)
        for secret in ("private text", "55.9", "Secret street",
                       "wall cavity", "receipt-1"):
            self.assertNotIn(secret, blob)
    def test_receipt_hostile_records_no_crash(self):
        rows = [None, "x", 42, [], {"worker": "agent.a"},
                e(task=["x"], receipt_id={"a": 1},
                  receipt_confirmed_by="agent.b",
                  receipt_evidence_root=["sha256:" + "a" * 64],
                  receipt_not_checked_count=2),
                self.re_("t9", "r9", verifier=123,
                         receipt_confirmed_by=123)]
        v = self.pr(rows)
        self.assertEqual(v["state"], "no_evidence")
        self.assertEqual(v["unconfirmed_or_malformed_receipt_records"], 2)
    def test_receipt_other_worker_ignored(self):
        v = self.pr([self.re_(worker="agent.z")])
        self.assertEqual((v["confirmed_receipts"],
                          v["unconfirmed_or_malformed_receipt_records"]),
                         (0, 0))
    def test_receipt_does_not_affect_score_flag(self):
        v = layers_view([self.re_()], "agent.a")
        self.assertFalse(v["affects_reputation_score"])
        self.assertEqual(v["mode"], "read_only_display")

class Confidence(unittest.TestCase):
    NOW = "2026-12-24T00:00:00Z"
    def rc(self, rows, agent="agent.a"):
        from layers import reputation_confidence
        return reputation_confidence(rows, agent, now=self.NOW)
    def row(self, verifier="agent.b", task="t1", outcome="verified",
            date="2026-12-20T10:00:00Z", **kw):
        d = {"worker": "agent.a", "verifier": verifier,
             "outcome": outcome, "task_id": task, "date": date}
        d.update(kw); return d
    def test_confidence_no_evidence_neutral(self):
        v = self.rc([])
        self.assertEqual((v["state"], v["display_score"], v["confidence"],
                          v["label"], v["interval"]),
                         ("no_evidence", 50.0, 0.0, "insufficient",
                          [0.0, 100.0]))
    def test_confidence_one_pass_shrinks_to_50(self):
        v = self.rc([self.row()])
        self.assertEqual((v["raw_score"], v["display_score"], v["label"]),
                         (100.0, 58.33, "insufficient"))
        self.assertLess(v["confidence"], 0.10)
    def test_confidence_single_verifier_farming_capped_low(self):
        rows = [self.row(task=f"t{i}",
                         date=f"2026-12-{1 + i % 20:02d}T10:00:00Z")
                for i in range(500)]
        v = self.rc(rows)
        self.assertEqual(v["label"], "low")
        self.assertLessEqual(v["confidence"], 0.14)
        self.assertLess(v["effective_sample_size"], 4.0)
    def test_confidence_diverse_verifiers_high(self):
        rows = [self.row(verifier=f"agent.v{i}", task=f"t{i}",
                         date=f"2026-11-{1 + i % 28:02d}T10:00:00Z")
                for i in range(50)]
        v = self.rc(rows)
        self.assertEqual((v["label"], v["distinct_verifiers"]), ("high", 50))
        self.assertGreater(v["display_score"], 90)
    def test_confidence_fail_lowers_display(self):
        passes = [self.row(verifier=f"agent.v{i}", task=f"t{i}")
                  for i in range(10)]
        before = self.rc(passes)["display_score"]
        after = self.rc(passes + [self.row(verifier="agent.vx",
                                           task="tx",
                                           outcome="failed")])
        self.assertLess(after["display_score"], before)
        self.assertEqual(after["fail_count"], 1)
    def test_confidence_self_alias_excluded(self):
        # homoglyph 1/l and Cyrillic lookalike of the worker id
        rows = [self.row(verifier="agent.а"),
                self.row(verifier="AGENT_A", task="t2"),
                self.row(verifier="agent.b", task="t3")]
        v = self.rc(rows)
        self.assertEqual((v["excluded_self_verified"], v["pass_count"]),
                         (2, 1))
    def test_confidence_future_and_missing_date_excluded(self):
        rows = [self.row(date="2027-01-01T00:00:00Z"),
                self.row(task="t2", date="2026-12-20"),
                self.row(task="t3")]
        del rows[1]["date"]
        v = self.rc(rows)
        self.assertEqual((v["excluded_future"], v["excluded_missing_date"],
                          v["pass_count"]), (1, 1, 1))
    def test_confidence_duplicates_and_contradiction(self):
        rows = [self.row(), self.row(),
                self.row(task="t2"), self.row(task="t2", outcome="failed"),
                self.row(task="t2")]
        v = self.rc(rows)
        self.assertEqual((v["pass_count"], v["duplicate_records"]), (1, 4))
    def test_confidence_corroboration_counts_once(self):
        rows = [self.row(), self.row(verifier="agent.c"),
                self.row(date="2026-12-21T10:00:00Z")]
        v = self.rc(rows)
        self.assertEqual((v["pass_count"], v["duplicate_records"],
                          v["distinct_verifiers"]), (1, 2, 1))
        shuffled = self.rc(list(reversed(rows)))
        self.assertEqual(v, shuffled)
    def test_confidence_not_checked_and_hostile_no_crash(self):
        rows = [None, "x", 42, [], {"worker": "agent.a"},
                self.row(outcome="not_checked"),
                self.row(task=["t"], verifier={"a": 1}),
                self.row(task="t9", verifier=123)]
        v = self.rc(rows)
        self.assertEqual((v["state"], v["not_checked_records"],
                          v["malformed_records"]),
                         ("no_evidence", 1, 2))
    def test_confidence_in_layers_view_read_only(self):
        v = layers_view([self.row()], "agent.a")
        self.assertFalse(v["affects_reputation_score"])
        self.assertEqual(v["reputation_confidence"]["pass_count"], 1)


if __name__ == "__main__":
    unittest.main()
