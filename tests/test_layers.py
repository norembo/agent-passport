import base64, hashlib, json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from layers import layers_view
from storage import (SQLiteStore, _ed25519_raw, canonical_agent_id,
                     join_id_rejection, registration_id_rejection)

def e(worker="agent.a", verifier="agent.b", outcome="verified", task="t1", **kw):
    d = {"worker": worker, "verifier": verifier, "outcome": outcome, "task_id": task}
    d.update(kw); return d

TEST_KEY_ID = hashlib.sha256(b"\x30" * 12 + b"\x01" * 32).hexdigest()  # signer: sha256(DER SPKI)
TEST_PUBKEY = (b"-----BEGIN PUBLIC KEY-----\n"
               + base64.b64encode(b"\x30" * 12 + b"\x01" * 32)
               + b"\n-----END PUBLIC KEY-----\n")

FIXED_NOW = "2026-12-24T12:00:00Z"

def checkpoint_kwargs(record_count, head_hash, key_id=TEST_KEY_ID,
                      pubkey=TEST_PUBKEY, verify=lambda pub, payload, sig: True,
                      signature=None, checkpoint_mutate=None,
                      envelope_mutate=None, now=FIXED_NOW):
    """layers_view kwargs for a signed daily checkpoint (fake signature
    verified through the injected callable, mirroring production fields).
    ``now`` is fixed by default so checkpoint freshness (48h) is judged
    deterministically, not against the wall clock."""
    checkpoint = {
        "date": "2026-12-23", "generated_at": "2026-12-23T21:55:00Z",
        "head_hash": head_hash, "ledger_head_hash": head_hash,
        "prev_checkpoint_hash": "0" * 64, "record_count": record_count,
        "records_root": "1" * 64, "source": "test",
        "type": "agent-passport-daily-checkpoint", "version": 1}
    if checkpoint_mutate:
        checkpoint_mutate(checkpoint)
    payload = json.dumps(checkpoint, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    envelope = {
        "algorithm": "Ed25519", "checkpoint_hash": digest,
        "key_id": key_id, "public_key_file": "test.pub.pem",
        "signature_b64": base64.b64encode(
            signature if signature is not None else b"\x00" * 64).decode(),
        "signed_payload": "canonical JSON of checkpoint (sorted keys, no spaces)",
        "signed_payload_sha256": digest, "signer_type": "test",
        "version": 1, "warning": "test"}
    if envelope_mutate:
        envelope_mutate(envelope)
    return {"checkpoint": checkpoint, "checkpoint_signature": envelope,
            "checkpoint_public_key": pubkey, "checkpoint_key_id": key_id,
            "checkpoint_verify_signature": verify, "now": now}


def chained(rows):
    """Rows as an intact ledger hash-chain prefix (passport formula:
    sha256 of canonical JSON without "hash", index from 0, prev_hash
    chaining from 64 zeroes). Non-dict hostile rows become inert
    placeholder entries so the chain itself stays valid; direct
    ungated/hostile layers_view behaviour is asserted separately."""
    out, prev = [], "0" * 64
    for i, row in enumerate(rows):
        entry = dict(row) if isinstance(row, dict) else {
            "worker": None, "verifier": None, "outcome": None,
            "task_id": None, "_hostile": repr(row)}
        entry["index"] = i
        entry["prev_hash"] = prev
        body = {k: v for k, v in entry.items() if k != "hash"}
        entry["hash"] = hashlib.sha256(json.dumps(
            body, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def gated_view(rows, agent_id="agent.a", covered=None):
    """layers_view over chained rows with a verified checkpoint
    covering them (all of them unless ``covered`` says otherwise):
    counting layers only ever count the checkpoint-covered,
    chain-valid prefix."""
    entries = chained(rows)
    n = len(entries) if covered is None else covered
    head = entries[n - 1]["hash"] if n else None
    return layers_view(entries, agent_id,
                       **checkpoint_kwargs(n, head))


class Layers(unittest.TestCase):
    def test_empty_no_evidence(self):
        v = gated_view([], "agent.a")
        self.assertTrue(all(c["score"] is None for c in v["task_type_matrix"]["categories"]))
        self.assertIsNone(v["failure_receipts"]["fail_rate"])
        self.assertEqual(v["auditor_reputation"]["tier"], "unproven")
        self.assertFalse(v["affects_reputation_score"])
    def test_untyped_unclassified(self):
        v = gated_view([e()], "agent.a")
        self.assertEqual(v["task_type_matrix"]["unclassified_verified_records"], 1)
        self.assertEqual(v["failure_receipts"]["verified_passes"], 1)
    def test_self_verify_ignored(self):
        v = gated_view([e(verifier="agent.a")], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 0)
    def test_canonical_self_verify_ignored(self):
        # A lookalike verifier (separator/homoglyph/confusable
        # variants of the worker) is the worker under canonical
        # identity comparison, never an independent verdict -- in
        # every layer that counts verdicts.
        for verifier in ("agent.f-oo", "agent.f0o", "agent.FOO",
                         "agent.fоо"):  # Cyrillic о
            rows = [e(worker="agent.foo", verifier=verifier,
                      task_type="code",
                      task_type_confirmed_by=verifier,
                      model_version="v1",
                      model_version_confirmed_by=verifier,
                      result_score=90)]
            v = gated_view(rows, "agent.foo")
            self.assertEqual(v["failure_receipts"]["verified_passes"],
                             0, verifier)
            self.assertEqual(
                v["task_type_matrix"]["unclassified_verified_records"],
                0, verifier)
            self.assertEqual(
                v["model_version_reputation"]["state"],
                "no_evidence", verifier)
            self.assertEqual(v["portability_proof"]
                             ["total_verified_records"], 0, verifier)
            v = gated_view(rows, verifier)
            self.assertEqual(v["auditor_reputation"]["verdicts"], 0,
                             verifier)
        # A genuinely distinct verifier still counts.
        v = gated_view([e(worker="agent.foo", verifier="agent.bar")],
                        "agent.foo")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 1)
    def test_typed_confirmed_scores(self):
        rows = [e(task=f"t{i}", task_type="code", task_type_confirmed_by="agent.b") for i in range(3)]
        rows[2]["verifier"] = "agent.c"; rows[2]["task_type_confirmed_by"] = "agent.c"
        cell = gated_view(rows, "agent.a")["task_type_matrix"]["categories"][0]
        self.assertEqual(cell["state"], "established"); self.assertGreater(cell["score"], 50)
    def test_typed_unconfirmed_ignored(self):
        v = gated_view([e(task_type="code")], "agent.a")
        self.assertEqual(v["task_type_matrix"]["categories"][0]["passes"], 0)
    def test_fail_and_not_checked(self):
        v = gated_view([e(task="t1"), e(task="t2", outcome="failed", failure_reason="late"),
                         e(task="t3", outcome="not_checked")], "agent.a")["failure_receipts"]
        self.assertEqual((v["fails"], v["not_checked"], v["fail_rate"]), (1, 1, 0.5))
    def test_duplicate_task_once(self):
        v = gated_view([e(), e()], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 1)
    def test_auditor_unreviewed_no_score(self):
        v = gated_view([e()], "agent.b")["auditor_reputation"]
        self.assertEqual((v["verdicts"], v["reviewed_verdicts"], v["score"]), (1, 0, None))
    def test_auditor_reviewed(self):
        rows = [e(task=f"t{i}", review_outcome="upheld", reviewed_by="agent.z") for i in range(5)]
        v = gated_view(rows, "agent.b")["auditor_reputation"]
        self.assertEqual(v["tier"], "provisional"); self.assertGreater(v["score"], 70)
    def test_auditor_self_review_ignored(self):
        v = gated_view([e(review_outcome="upheld", reviewed_by="agent.b")], "agent.b")
        self.assertEqual(v["auditor_reputation"]["reviewed_verdicts"], 0)
    def mv(self, rows):
        return gated_view(rows, "agent.a")["model_version_reputation"]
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
        # A non-string verifier is not a usable verifier id: the
        # verdict does not count and manufactures no distinct
        # verifier.
        rows = [self.ve("t1", "model-v1", 80),
                self.ve("t2", "model-v1", 80, verifier=123,
                        model_version_confirmed_by=123)]
        version = self.mv(rows)["versions"][0]
        self.assertEqual((version["passes"],
                          version["distinct_verifiers"]), (1, 1))
    def test_matrix_mixed_type_verifier_no_crash(self):
        rows = [e(task="t1", task_type="code", task_type_confirmed_by="agent.b"),
                e(task="t2", task_type="code", verifier=123,
                  task_type_confirmed_by=123)]
        cell = gated_view(rows, "agent.a")["task_type_matrix"]["categories"][0]
        self.assertEqual((cell["passes"],
                          cell["distinct_verifiers"]), (1, 1))
    def test_unhashable_task_id_no_crash(self):
        v = gated_view([e(task=["x"]), e(task={"a": 1})], "agent.a")
        self.assertEqual(v["failure_receipts"]["verified_passes"], 2)

    def pp(self, rows):
        return gated_view(rows, "agent.a")["portability_proof"]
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
        reasons = gated_view(rows, "agent.a")["failure_receipts"]["fails_by_reason"]
        self.assertEqual(reasons, {"other": 1})


    def pr(self, rows, agent="agent.a"):
        return gated_view(rows, agent)["physical_work_receipt"]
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
        # The verifier=123 row is not a verdict (unusable verifier
        # id), so only the malformed-receipt dict row is counted.
        self.assertEqual(v["unconfirmed_or_malformed_receipt_records"], 1)
        # Direct ungated hostile input: no crash, no evidence.
        v = layers_view(rows, "agent.a")
        self.assertFalse(v["checkpoint_verified"])
        self.assertEqual(
            v["physical_work_receipt"]["confirmed_receipts"], 0)
    def test_receipt_other_worker_ignored(self):
        v = self.pr([self.re_(worker="agent.z")])
        self.assertEqual((v["confirmed_receipts"],
                          v["unconfirmed_or_malformed_receipt_records"]),
                         (0, 0))
    def test_receipt_does_not_affect_score_flag(self):
        v = gated_view([self.re_()], "agent.a")
        self.assertFalse(v["affects_reputation_score"])
        self.assertEqual(v["mode"], "read_only_display")

    def test_canonical_distinct_verifiers_everywhere(self):
        # agent.b and agent.8 are one canonical verifier (b/8
        # homoglyph class); agent.c is a second. Lookalikes must
        # not manufacture a distinct verifier in any layer.
        verifiers = ("agent.b", "agent.8", "agent.c")
        rows = [e(task=f"t{i}", verifier=v, task_type="code",
                  task_type_confirmed_by=v)
                for i, v in enumerate(verifiers)]
        cell = gated_view(rows, "agent.a")["task_type_matrix"]["categories"][0]
        self.assertEqual((cell["passes"], cell["distinct_verifiers"]),
                         (3, 2))
        rows = [e(task=f"t{i}", verifier=v, model_version="model-v1",
                  model_version_confirmed_by=v, result_score=90)
                for i, v in enumerate(verifiers)]
        version = self.mv(rows)["versions"][0]
        self.assertEqual((version["passes"],
                          version["distinct_verifiers"]), (3, 2))
        rows = [self.re_(f"t{i}", f"r{i}", "sha256:" + chr(97 + i) * 64,
                         verifier=v, receipt_confirmed_by=v)
                for i, v in enumerate(verifiers)]
        receipt = self.pr(rows)
        self.assertEqual((receipt["confirmed_receipts"],
                          receipt["distinct_verifiers"]), (3, 2))
    def test_auditor_lookalike_review_ignored(self):
        # reviewed_by lookalikes of the auditor (agent.b/agent.8)
        # or of the worker (agent.a variants), and unusable
        # reviewer ids, are self-review, never independent review.
        reviewers = ("agent.8", "AGENT.B", "agent.a-", "agent.\u0430",
                     123, "---", None)
        rows = [e(task=f"t{i}", review_outcome="upheld",
                  reviewed_by=r) for i, r in enumerate(reviewers)]
        v = gated_view(rows, "agent.b")["auditor_reputation"]
        self.assertEqual((v["verdicts"], v["reviewed_verdicts"]),
                         (len(reviewers), 0))
        rows.append(e(task="tz", review_outcome="upheld",
                      reviewed_by="agent.z"))
        v = gated_view(rows, "agent.b")["auditor_reputation"]
        self.assertEqual((v["reviewed_verdicts"], v["upheld"]), (1, 1))
    def test_unusable_verifier_id_not_a_verdict(self):
        for verifier in (123, None, "", "---", "\u200b", "x" * 300,
                         ["agent.b"], {"id": "agent.b"}):
            v = gated_view([e(verifier=verifier)], "agent.a")
            self.assertEqual(
                v["failure_receipts"]["verified_passes"], 0,
                repr(verifier))
            self.assertEqual(
                v["task_type_matrix"]["unclassified_verified_records"],
                0, repr(verifier))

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
        row = self.row(date="2025-12-20T10:00:00Z")
        row["hash"] = "a" * 64
        # Without a verified checkpoint the confidence layer fails
        # closed: neutral 50, no counts from the unverified ledger.
        v = layers_view([row], "agent.a")
        self.assertFalse(v["affects_reputation_score"])
        gated = v["reputation_confidence"]
        self.assertEqual((gated["state"], gated["display_score"],
                          gated["pass_count"], gated["checkpoint_verified"]),
                         ("checkpoint_unverified", 50.0, 0, False))
        # With a verified checkpoint covering the (chain-valid)
        # entry it counts.
        entries = chained([row])
        v = layers_view(entries, "agent.a",
                        **checkpoint_kwargs(1, entries[0]["hash"]))
        self.assertFalse(v["affects_reputation_score"])
        self.assertEqual(v["reputation_confidence"]["pass_count"], 1)
        self.assertTrue(v["reputation_confidence"]["checkpoint_verified"])
        self.assertEqual(v["reputation_confidence"]["checkpoint_entries"], 1)


class CheckpointGate(unittest.TestCase):
    def entries(self, n, worker="agent.a", outcome="verified", start=1):
        return chained(
            [{"worker": worker, "verifier": f"agent.v{start + i}",
              "outcome": outcome, "task_id": f"t{start + i}",
              "date": f"2025-11-{1 + i % 28:02d}T10:00:00Z"}
             for i in range(n)])
    def gated(self, rows, agent="agent.a", **kw):
        kw.setdefault("now", FIXED_NOW)
        return layers_view(rows, agent, **kw)["reputation_confidence"]
    def test_suffix_truncation_fails_closed(self):
        from layers import reputation_confidence
        rows = self.entries(25) + self.entries(1, worker="agent.other",
                                               start=26)
        # Ungated, the truncated prefix alone would show 91.67.
        self.assertEqual(reputation_confidence(rows, "agent.a")
                         ["display_score"], 91.67)
        v = self.gated(rows, **checkpoint_kwargs(51, f"{51:064x}"))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"], v["confidence"], v["label"],
                          v["pass_count"], v["fail_count"],
                          v["checkpoint_verified"]),
                         ("checkpoint_unverified", "ledger_truncated",
                          50.0, 0.0, "insufficient", 0, 0, False))
    def test_missing_checkpoint_fails_closed(self):
        v = self.gated(self.entries(25))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"], v["pass_count"]),
                         ("checkpoint_unverified", "missing_checkpoint",
                          50.0, 0))
    def test_head_mismatch_fails_closed(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(3, "f" * 64))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"]),
                         ("checkpoint_unverified",
                          "checkpoint_head_mismatch", 50.0))
    def test_bad_signature_fails_closed(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"], verify=lambda pub, payload, sig: False))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"]),
                         ("checkpoint_unverified", "bad_signature", 50.0))
    def test_key_id_and_hash_mismatch_fail_closed(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            envelope_mutate=lambda env: env.update(key_id="attacker-key")))
        self.assertEqual(v["checkpoint_reason"], "key_id_mismatch")
        self.assertEqual(v["display_score"], 50.0)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            envelope_mutate=lambda env: env.update(
                checkpoint_hash="0" * 64)))
        self.assertEqual(v["checkpoint_reason"], "checkpoint_hash_mismatch")
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(type="other")))
        self.assertEqual(v["checkpoint_reason"], "checkpoint_type_mismatch")
    def test_verified_checkpoint_counts_only_covered_prefix(self):
        rows = self.entries(25) + self.entries(5, outcome="failed",
                                               start=26)
        # The 5 failures are newer than the checkpoint: not counted
        # until a later checkpoint covers them.
        v = self.gated(rows, **checkpoint_kwargs(25, rows[24]["hash"]))
        self.assertEqual((v["checkpoint_verified"],
                          v["checkpoint_entries"], v["pass_count"],
                          v["fail_count"], v["display_score"]),
                         (True, 25, 25, 0, 91.67))
    def test_verified_checkpoint_exact_ledger_and_zero(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(3, rows[-1]["hash"]))
        self.assertEqual((v["checkpoint_verified"], v["pass_count"]),
                         (True, 3))
        v = self.gated(rows, **checkpoint_kwargs(0, None))
        self.assertEqual((v["checkpoint_verified"],
                          v["checkpoint_entries"], v["pass_count"],
                          v["display_score"], v["label"]),
                         (True, 0, 0, 50.0, "insufficient"))
    def test_stale_checkpoint_fails_closed_despite_valid_signature(self):
        # A dead daily job / rollback to an old checkpoint must not
        # freeze the display: signature verifies, freshness does not.
        rows = self.entries(25) + self.entries(5, outcome="failed",
                                               start=26)
        v = self.gated(rows, **checkpoint_kwargs(
            25, rows[24]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                date="2020-01-01",
                generated_at="2020-01-01T21:55:00Z")))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"], v["pass_count"],
                          v["checkpoint_verified"]),
                         ("checkpoint_unverified", "checkpoint_stale",
                          50.0, 0, False))
        # Boundary: exactly 48h old is fresh, 48h + 1s is stale.
        v = self.gated(rows, **checkpoint_kwargs(
            25, rows[24]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                date="2026-12-22",
                generated_at="2026-12-22T12:00:00Z")))
        self.assertTrue(v["checkpoint_verified"])
        v = self.gated(rows, **checkpoint_kwargs(
            25, rows[24]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                date="2026-12-22",
                generated_at="2026-12-22T11:59:59Z")))
        self.assertEqual(v["checkpoint_reason"], "checkpoint_stale")
    def test_future_checkpoint_rejected(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                date="2999-01-01",
                generated_at="2999-01-01T21:55:00Z")))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"], v["pass_count"]),
                         ("checkpoint_unverified",
                          "checkpoint_date_future", 50.0, 0))
        # generated_at more than 1h ahead of now is also rejected,
        # even with a plausible date.
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                date="2026-12-24",
                generated_at="2026-12-24T14:00:00Z")))
        self.assertEqual(v["checkpoint_reason"],
                         "checkpoint_generated_in_future")
    def test_fresh_checkpoint_with_local_offset_ok(self):
        # 23:55 Vilnius (+02:00) is 21:55Z; date is the local date.
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                generated_at="2026-12-23T23:55:00+02:00")))
        self.assertEqual((v["checkpoint_verified"], v["pass_count"]),
                         (True, 3))
    def test_checkpoint_date_generated_mismatch_and_invalid_date(self):
        rows = self.entries(3)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                generated_at="2026-12-22T21:55:00Z")))
        self.assertEqual((v["checkpoint_reason"], v["display_score"]),
                         ("checkpoint_date_mismatch", 50.0))
        for bad_date in ("2026-02-30", "2026-12-23T00:00:00Z", None):
            v = self.gated(rows, **checkpoint_kwargs(
                3, rows[-1]["hash"],
                checkpoint_mutate=lambda cp, d=bad_date: cp.update(date=d)))
            self.assertEqual(v["checkpoint_reason"],
                             "invalid_checkpoint_date", bad_date)
        v = self.gated(rows, **checkpoint_kwargs(
            3, rows[-1]["hash"],
            checkpoint_mutate=lambda cp: cp.update(
                generated_at="2026-12-23 21:55:00")))
        self.assertEqual(v["checkpoint_reason"], "invalid_generated_at")
    def test_verify_checkpoint_helper_reasons(self):
        from layers import verify_checkpoint
        rows = self.entries(2)
        kw = checkpoint_kwargs(2, rows[-1]["hash"])
        ok, covered, reason = verify_checkpoint(
            rows, kw["checkpoint"], kw["checkpoint_signature"],
            kw["checkpoint_public_key"], kw["checkpoint_key_id"],
            verify_signature=kw["checkpoint_verify_signature"],
            now=kw["now"])
        self.assertEqual((ok, covered, reason), (True, 2, None))
        self.assertEqual(verify_checkpoint(rows, None, None, None, "x"),
                         (False, 0, "missing_checkpoint"))
        kw = checkpoint_kwargs(True, rows[-1]["hash"])
        self.assertEqual(verify_checkpoint(
            rows, kw["checkpoint"], kw["checkpoint_signature"],
            kw["checkpoint_public_key"], kw["checkpoint_key_id"],
            verify_signature=kw["checkpoint_verify_signature"],
            now=kw["now"])[2],
            "invalid_record_count")
    def test_checkpoint_version_strict_int(self):
        # True and 1.0 both == 1 but are not the integer version:
        # checkpoint and envelope versions must be strict ints.
        from layers import verify_checkpoint
        rows = self.entries(2)
        for bad in (True, 1.0, "1", None):
            for mutate in (
                    {"checkpoint_mutate":
                     lambda cp, b=bad: cp.update(version=b)},
                    {"envelope_mutate":
                     lambda env, b=bad: env.update(version=b)}):
                kw = checkpoint_kwargs(2, rows[-1]["hash"], **mutate)
                self.assertEqual(verify_checkpoint(
                    rows, kw["checkpoint"], kw["checkpoint_signature"],
                    kw["checkpoint_public_key"],
                    kw["checkpoint_key_id"],
                    verify_signature=kw["checkpoint_verify_signature"],
                    now=kw["now"]),
                    (False, 0, "checkpoint_version_mismatch"),
                    (bad, mutate.keys()))
                v = self.gated(rows, **kw)
                self.assertEqual((v["state"], v["display_score"]),
                                 ("checkpoint_unverified", 50.0))
    def test_signature_unavailable_without_cryptography(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            pass
        else:
            self.skipTest("cryptography installed; real-verify test covers it")
        rows = self.entries(2)
        v = self.gated(rows, **checkpoint_kwargs(
            2, rows[-1]["hash"], verify=None))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"]),
                         ("checkpoint_unverified",
                          "signature_verification_unavailable", 50.0))
    def test_real_ed25519_checkpoint(self):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey)
        except ImportError:
            self.skipTest("cryptography not installed")
        key = Ed25519PrivateKey.generate()
        pub_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        key_id = hashlib.sha256(der).hexdigest()
        rows = self.entries(3)
        kw = checkpoint_kwargs(3, rows[-1]["hash"], key_id=key_id,
                               pubkey=pub_pem, verify=None)
        payload = json.dumps(kw["checkpoint"], sort_keys=True,
                             separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        kw["checkpoint_signature"]["signature_b64"] = base64.b64encode(
            key.sign(payload)).decode()
        v = self.gated(rows, **kw)
        self.assertEqual((v["checkpoint_verified"], v["pass_count"],
                          v["checkpoint_key_id_bound"]), (True, 3, True))
        sig = bytearray(key.sign(payload)); sig[0] ^= 1
        kw["checkpoint_signature"]["signature_b64"] = base64.b64encode(
            bytes(sig)).decode()
        v = self.gated(rows, **kw)
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"]),
                         ("checkpoint_unverified", "bad_signature", 50.0))
    def test_canonical_collision_worker_in_entries(self):
        rows = chained(
            [{"worker": "agent.foo", "verifier": "agent.b",
              "outcome": "verified", "task_id": "t1",
              "date": "2025-11-01T10:00:00Z"},
             {"worker": "agent.f-oo", "verifier": "agent.c",
              "outcome": "verified", "task_id": "t2",
              "date": "2025-11-02T10:00:00Z"}])
        v = self.gated(rows, agent="agent.foo",
                       **checkpoint_kwargs(2, rows[-1]["hash"]))
        self.assertEqual((v["state"], v["checkpoint_reason"],
                          v["display_score"], v["pass_count"],
                          v["checkpoint_verified"]),
                         ("canonical_id_collision",
                          "canonical_id_collision", 50.0, 0, True))
    def test_canonical_collision_verifiers_in_entries(self):
        rows = chained(
            [{"worker": "agent.a", "verifier": verifier,
              "outcome": "verified", "task_id": f"t{i}",
              "date": "2025-11-01T10:00:00Z"}
             for i, verifier in enumerate(("agent.b", "agent.8"))])
        v = self.gated(rows, **checkpoint_kwargs(2, rows[-1]["hash"]))
        self.assertEqual((v["state"], v["display_score"], v["pass_count"]),
                         ("canonical_id_collision", 50.0, 0))
        rows = chained([dict(row, verifier="agent.c")
                        if i == 1 else
                        {k: v for k, v in row.items()
                         if k not in ("index", "prev_hash", "hash")}
                        for i, row in enumerate(rows)])
        v = self.gated(rows, **checkpoint_kwargs(2, rows[-1]["hash"]))
        self.assertEqual(v["pass_count"], 2)

    def rich_rows(self):
        return [e(task="t1", task_type="code",
                  task_type_confirmed_by="agent.b",
                  model_version="model-v1",
                  model_version_confirmed_by="agent.b",
                  result_score=90,
                  result_score_confirmed_by="agent.b",
                  evidence_hash="a" * 64,
                  evidence_hash_confirmed_by="agent.b",
                  date="2026-12-20T10:00:00Z",
                  receipt_id="r1", receipt_confirmed_by="agent.b",
                  receipt_evidence_root="sha256:" + "b" * 64,
                  receipt_not_checked_count=2),
                e(task="t2", outcome="failed", failure_reason="late",
                  date="2026-12-20T10:00:00Z")]
    def assert_all_no_evidence(self, v):
        self.assertFalse(v["checkpoint_verified"])
        self.assertEqual(v["checkpoint_entries"], 0)
        self.assertFalse(v["checkpoint_chain_valid"])
        cell = v["task_type_matrix"]["categories"][0]
        self.assertEqual((cell["passes"], cell["score"],
                          v["task_type_matrix"]
                          ["unclassified_verified_records"]),
                         (0, None, 0))
        self.assertEqual((v["failure_receipts"]["verified_passes"],
                          v["failure_receipts"]["fails"],
                          v["failure_receipts"]["fail_rate"]),
                         (0, 0, None))
        self.assertEqual((v["auditor_reputation"]["verdicts"],
                          v["auditor_reputation"]["tier"]),
                         (0, "unproven"))
        self.assertEqual((v["model_version_reputation"]["state"],
                          v["model_version_reputation"]
                          ["unversioned_verified_records"]),
                         ("no_evidence", 0))
        self.assertEqual((v["portability_proof"]
                          ["total_verified_records"],
                          v["portability_proof"]["export_score"]),
                         (0, None))
        self.assertEqual((v["physical_work_receipt"]["state"],
                          v["physical_work_receipt"]
                          ["confirmed_receipts"]),
                         ("no_evidence", 0))
        self.assertEqual((v["reputation_confidence"]["state"],
                          v["reputation_confidence"]["display_score"],
                          v["reputation_confidence"]["pass_count"]),
                         ("checkpoint_unverified", 50.0, 0))
    def test_unverified_checkpoint_all_layers_no_evidence(self):
        rows = chained(self.rich_rows())
        v = layers_view(rows, "agent.a")
        self.assertEqual(v["checkpoint_reason"], "missing_checkpoint")
        self.assert_all_no_evidence(v)
        # The auditor layer is gated too, not just worker layers.
        v = layers_view(rows, "agent.b")
        self.assert_all_no_evidence(v)
    def test_suffix_truncation_all_layers_no_evidence(self):
        rows = chained(self.rich_rows())
        # Checkpoint anchors 10 records; only 2 are present.
        v = layers_view(rows, "agent.a",
                        **checkpoint_kwargs(10, "f" * 64))
        self.assertEqual(v["checkpoint_reason"], "ledger_truncated")
        self.assert_all_no_evidence(v)
    def test_tampered_covered_entry_chain_invalid_all_layers(self):
        rows = chained(self.rich_rows())
        head = rows[-1]["hash"]
        # Flip a covered outcome without recomputing hashes: the
        # checkpoint signature/head still verify, the recomputed
        # chain does not.
        rows[0]["outcome"] = "failed"
        v = layers_view(rows, "agent.a",
                        **checkpoint_kwargs(len(rows), head))
        self.assertEqual(v["checkpoint_reason"], "chain_invalid")
        self.assertEqual(v["reputation_confidence"]
                         ["checkpoint_reason"], "chain_invalid")
        self.assert_all_no_evidence(v)
        # A forged prev_hash/index inside the prefix likewise.
        rows = chained(self.rich_rows())
        rows[1]["prev_hash"] = "0" * 64
        v = layers_view(rows, "agent.a",
                        **checkpoint_kwargs(len(rows), head))
        self.assertEqual(v["checkpoint_reason"], "chain_invalid")
        self.assert_all_no_evidence(v)
    def test_checkpoint_prefix_only_all_layers(self):
        rows = self.rich_rows() + [
            e(task="t3", outcome="failed", failure_reason="late",
              task_type="code", task_type_confirmed_by="agent.b",
              date="2026-12-20T10:00:00Z")]
        v = gated_view(rows, "agent.a", covered=2)
        self.assertTrue(v["checkpoint_verified"])
        self.assertTrue(v["checkpoint_chain_valid"])
        self.assertEqual(v["checkpoint_entries"], 2)
        self.assertIsNone(v["checkpoint_reason"])
        # The post-checkpoint failure counts in no layer yet.
        self.assertEqual((v["failure_receipts"]["verified_passes"],
                          v["failure_receipts"]["fails"]), (1, 1))
        cell = v["task_type_matrix"]["categories"][0]
        self.assertEqual((cell["passes"], cell["fails"]), (1, 0))


class RelayCanonicalCollision(unittest.TestCase):
    def register(self, relay, agent_id, seed_byte):
        from relay import ed25519_keypair, make_envelope, solve_pow
        seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", agent_id, "agent.velora",
                            seed, public_key=pub_b64, operator="test")
        return relay.register({"agent_id": agent_id, "operator": "test",
                               "public_key": pub_b64,
                               "pow": solve_pow(agent_id, pub_b64, 0),
                               "envelope": env})
    def test_register_collision_with_existing(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 1)
        for lookalike in ("agent.f-oo", "agent.f0o", "agent.fo0"):
            with self.assertRaises(RelayError) as ctx:
                self.register(relay, lookalike, 2)
            self.assertEqual(ctx.exception.code, "canonical_id_collision")
        # A genuinely distinct id still registers.
        self.register(relay, "agent.bar", 3)
    def test_register_collision_with_reserved_and_bound(self):
        from relay import Relay, RelayError, ed25519_keypair
        relay = Relay(pow_zeros=0, reserved_ids={"agent.foo"})
        with self.assertRaises(RelayError) as ctx:
            self.register(relay, "agent.f-oo", 4)
        self.assertEqual(ctx.exception.code, "canonical_id_collision")
        seed, pub = ed25519_keypair(bytes([5]) * 32)
        bound = {"agent.foo": base64.b64encode(pub).decode()}
        relay = Relay(pow_zeros=0, reserved_ids={"agent.f-oo"},
                      bound_keys=bound)
        with self.assertRaises(RelayError) as ctx:
            self.register(relay, "agent.f0o", 6)
        self.assertEqual(ctx.exception.code, "canonical_id_collision")
        # The exact bound id itself registers with its passport key,
        # even though a lookalike is reserved alongside it.
        result = self.register(relay, "agent.foo", 5)
        self.assertEqual(result["status"], "active")
    def test_exact_reregister_same_key_still_works(self):
        from relay import Relay
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 7)
        result = self.register(relay, "agent.foo", 7)
        self.assertTrue(result["already_registered"])


class RelayLoadIdentityCollisions(unittest.TestCase):
    """_load must reject a persisted canonical collision pair, a
    reserved/bound lookalike, and a current key in retired_keys --
    pre-existing squatting/takeover must not survive a restart."""
    def register(self, relay, agent_id, seed_byte):
        from relay import ed25519_keypair, make_envelope, solve_pow
        seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", agent_id, "agent.velora",
                            seed, public_key=pub_b64, operator="test")
        return relay.register({"agent_id": agent_id, "operator": "test",
                               "public_key": pub_b64,
                               "pow": solve_pow(agent_id, pub_b64, 0),
                               "envelope": env})

    def state_with(self, tmp, registrations, filename="relay.json"):
        from relay import Relay
        path = os.path.join(tmp, filename)
        relay = Relay(pow_zeros=0, state_path=path)
        for agent_id, seed_byte in registrations:
            self.register(relay, agent_id, seed_byte)
        with open(path, encoding="utf-8") as fh:
            return path, json.load(fh)

    def write(self, path, state):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    def test_load_rejects_canonical_collision_pair(self):
        from relay import Relay
        with tempfile.TemporaryDirectory() as tmp:
            path, state = self.state_with(
                tmp, [("agent.foo", 51), ("agent.bar", 52)])
            # Rename the second agent to a lookalike of the first,
            # as a pre-fix / migrated state could contain.
            state["agents"]["agent.f-oo"] = state["agents"].pop("agent.bar")
            self.write(path, state)
            with self.assertRaises(ValueError):
                Relay(pow_zeros=0, state_path=path)

    def test_load_rejects_reserved_and_bound_lookalike(self):
        from relay import Relay, ed25519_keypair
        with tempfile.TemporaryDirectory() as tmp:
            path, state = self.state_with(tmp, [("agent.f-oo", 53)])
            self.write(path, state)
            with self.assertRaises(ValueError):
                Relay(pow_zeros=0, state_path=path,
                      reserved_ids={"agent.foo"})
            _seed, pub = ed25519_keypair(bytes([54]) * 32)
            with self.assertRaises(ValueError):
                Relay(pow_zeros=0, state_path=path,
                      bound_keys={"agent.foo":
                                  base64.b64encode(pub).decode()})
            # The exact bound id itself loads fine even with a
            # lookalike reserved alongside it (mirrors register).
            path, state = self.state_with(tmp, [("agent.foo", 54)],
                                          filename="relay2.json")
            self.write(path, state)
            _seed, pub = ed25519_keypair(bytes([54]) * 32)
            loaded = Relay(
                pow_zeros=0, state_path=path,
                reserved_ids={"agent.f-oo"},
                bound_keys={"agent.foo": base64.b64encode(pub).decode()})
            self.assertIn("agent.foo", loaded.agents)

    def test_load_rejects_current_key_in_retired(self):
        from relay import Relay, ed25519_keypair, make_envelope
        with tempfile.TemporaryDirectory() as tmp:
            path, state = self.state_with(tmp, [("agent.foo", 55)])
            current = state["agents"]["agent.foo"]["public_key"]
            for retired in ([current],
                            [base64.b64decode(current).hex()],
                            ["legacy-junk", current]):
                tampered = json.loads(json.dumps(state))
                tampered["agents"]["agent.foo"]["retired_keys"] = retired
                self.write(path, tampered)
                with self.assertRaises(ValueError, msg=repr(retired)):
                    Relay(pow_zeros=0, state_path=path)
            # A genuinely retired (different) key loads fine.
            _seed, old_pub = ed25519_keypair(bytes([56]) * 32)
            tampered = json.loads(json.dumps(state))
            tampered["agents"]["agent.foo"]["retired_keys"] = [
                base64.b64encode(old_pub).decode()]
            self.write(path, tampered)
            self.assertIn("agent.foo",
                          Relay(pow_zeros=0, state_path=path).agents)


class RelayKeyRotationReuse(unittest.TestCase):
    """rotate_key must never re-activate the current or a retired key."""
    def key(self, seed_byte):
        from relay import ed25519_keypair
        seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
        return seed, base64.b64encode(pub).decode()
    def register(self, relay, agent_id, seed_byte):
        from relay import make_envelope, solve_pow
        seed, pub_b64 = self.key(seed_byte)
        env = make_envelope("agent.register", agent_id, "agent.velora",
                            seed, public_key=pub_b64, operator="test")
        return relay.register({"agent_id": agent_id, "operator": "test",
                               "public_key": pub_b64,
                               "pow": solve_pow(agent_id, pub_b64, 0),
                               "envelope": env})
    def rotate_payload(self, agent_id, cur_seed_byte, new_seed_byte,
                       new_pub_b64=None):
        from relay import make_envelope
        cur_seed, _ = self.key(cur_seed_byte)
        new_seed, derived_b64 = self.key(new_seed_byte)
        new_pub_b64 = derived_b64 if new_pub_b64 is None else new_pub_b64
        env = make_envelope("agent.rotate_key", agent_id, "agent.velora",
                            cur_seed, new_public_key=new_pub_b64)
        confirm = make_envelope("agent.rotate_key.confirm", agent_id,
                                "agent.velora", new_seed,
                                new_public_key=new_pub_b64)
        return {"agent_id": agent_id, "new_public_key": new_pub_b64,
                "envelope": env, "confirm_envelope": confirm}
    def rotate(self, relay, agent_id, cur_seed_byte, new_seed_byte, **kw):
        return relay.rotate_key(self.rotate_payload(
            agent_id, cur_seed_byte, new_seed_byte, **kw))

    def test_rotate_to_same_key_rejected(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 11)
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 11, 11)
        self.assertEqual((ctx.exception.code, ctx.exception.status),
                         ("key_reuse", 409))
        agent = relay.agents["agent.foo"]
        self.assertEqual(agent["public_key"], self.key(11)[1])
        self.assertEqual(agent.get("retired_keys", []), [])

    def test_bound_agent_rotation_updates_bound_and_reregisters(self):
        # Passport-bound agent.foo (key A) rotates to B: the bound
        # key must follow, or re-registering with B is refused
        # for not matching bound A while A is retired -- deadlock.
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0,
                      bound_keys={"agent.foo": self.key(11)[1]})
        self.register(relay, "agent.foo", 11)
        self.rotate(relay, "agent.foo", 11, 12)
        self.assertEqual(relay.bound_keys["agent.foo"],
                         self.key(12)[1])
        result = self.register(relay, "agent.foo", 12)
        self.assertTrue(result["already_registered"])
        # The retired bound key no longer registers the id.
        with self.assertRaises(RelayError):
            self.register(relay, "agent.foo", 11)
        # Even with a stale bound key naming A (pre-fix state /
        # passport file not yet updated), the existing agent
        # re-registering with its current key B is exempt.
        relay.bound_keys["agent.foo"] = self.key(11)[1]
        result = self.register(relay, "agent.foo", 12)
        self.assertTrue(result["already_registered"])
        # A third key is still refused for the bound id.
        with self.assertRaises(RelayError) as ctx:
            self.register(relay, "agent.foo", 13)
        self.assertEqual(ctx.exception.code, "forbidden")

    def test_rotate_to_same_key_alternate_encoding_rejected(self):
        # Same decoded bytes under a non-canonical base64 encoding
        # (pad bits flipped) is still the current key.
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 11)
        pub_b64 = self.key(11)[1]
        alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "abcdefghijklmnopqrstuvwxyz0123456789+/")
        variant = (pub_b64[:42]
                   + alphabet[alphabet.index(pub_b64[42]) ^ 1]
                   + pub_b64[43:])
        self.assertNotEqual(variant, pub_b64)
        self.assertEqual(base64.b64decode(variant),
                         base64.b64decode(pub_b64))
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 11, 11, new_pub_b64=variant)
        self.assertEqual(ctx.exception.code, "key_reuse")

    def test_rotate_back_to_retired_rejected_fresh_still_works(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 11)
        self.rotate(relay, "agent.foo", 11, 12)          # 0 -> 1
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 12, 11)      # 1 -> 0 retired
        self.assertEqual((ctx.exception.code, ctx.exception.status),
                         ("key_reuse", 409))
        self.assertEqual(relay.agents["agent.foo"]["public_key"],
                         self.key(12)[1])
        self.rotate(relay, "agent.foo", 12, 13)          # fresh still works
        for retired_byte in (12, 11):                    # 2 -> 1 and 2 -> 0
            with self.assertRaises(RelayError) as ctx:
                self.rotate(relay, "agent.foo", 13, retired_byte)
            self.assertEqual(ctx.exception.code, "key_reuse")
        agent = relay.agents["agent.foo"]
        self.assertEqual(agent["public_key"], self.key(13)[1])
        self.assertEqual(agent["retired_keys"],
                         [self.key(11)[1], self.key(12)[1]])

    def test_failed_rotation_does_not_burn_nonce(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 11)
        self.rotate(relay, "agent.foo", 11, 12)
        payload = self.rotate_payload("agent.foo", 12, 11)
        seen_before = set(relay.seen)
        for _ in range(2):
            # Retry of the identical envelopes must fail the same way,
            # not as replay_detected: the first attempt consumed no
            # message_id/nonce. (The envelopes bind the retired key,
            # so they cannot be reused for a fresh key; instead check
            # state is untouched and a valid rotation then succeeds.)
            with self.assertRaises(RelayError) as ctx:
                relay.rotate_key(payload)
            self.assertEqual(ctx.exception.code, "key_reuse")
            self.assertEqual(set(relay.seen), seen_before)
        self.assertEqual(relay.agents["agent.foo"]["public_key"],
                         self.key(12)[1])
        self.rotate(relay, "agent.foo", 12, 13)
        self.assertEqual(relay.agents["agent.foo"]["public_key"],
                         self.key(13)[1])

    def test_malformed_retired_entries(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 21)
        self.rotate(relay, "agent.foo", 21, 22)
        agent = relay.agents["agent.foo"]
        # Stored without padding: still the retired key, still rejected.
        agent["retired_keys"] = [self.key(21)[1].rstrip("=")]
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 22, 21)
        self.assertEqual(ctx.exception.code, "key_reuse")
        # Stored as a bare string instead of a list: still rejected.
        agent["retired_keys"] = self.key(21)[1]
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 22, 21)
        self.assertEqual(ctx.exception.code, "key_reuse")
        # Unparseable, non-matching entry does not block a fresh key.
        agent["retired_keys"] = ["!!!not-base64!!!"]
        self.rotate(relay, "agent.foo", 22, 23)
        self.assertEqual(agent["public_key"], self.key(23)[1])
        # Corrupt container fails closed rather than rotating blind.
        agent["retired_keys"] = 12345
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 23, 24)
        self.assertEqual(ctx.exception.status, 500)
        self.assertEqual(agent["public_key"], self.key(23)[1])

    def retired_variants(self, seed_byte):
        """Every spelling of one retired key that must still count
        as that key: PEM/DER/raw, base64/base64url, whitespace and
        padding variants, hex, flipped pad bits."""
        _seed, pub_b64 = self.key(seed_byte)
        raw = base64.b64decode(pub_b64)
        der = bytes.fromhex("302a300506032b6570032100") + raw
        pem = ("-----BEGIN PUBLIC KEY-----\n"
               + base64.b64encode(der).decode()
               + "\n-----END PUBLIC KEY-----\n")
        alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "abcdefghijklmnopqrstuvwxyz0123456789+/")
        pad_bit_variant = (pub_b64[:42]
                           + alphabet[alphabet.index(pub_b64[42]) ^ 1]
                           + pub_b64[43:])
        return {
            "pem": pem,
            "pem_crlf_spaces": pem.replace("\n", "\r\n").replace(
                "-----BEGIN", "  -----BEGIN").replace(
                "-----\r\n", "-----  \r\n"),
            "pem_no_newlines": pem.replace("\n", ""),
            "der_b64": base64.b64encode(der).decode(),
            "der_b64url_no_pad":
                base64.urlsafe_b64encode(der).decode().rstrip("="),
            "raw_b64url": base64.urlsafe_b64encode(raw).decode(),
            "raw_b64url_no_pad":
                base64.urlsafe_b64encode(raw).decode().rstrip("="),
            "raw_no_pad": pub_b64.rstrip("="),
            "raw_excess_padding": pub_b64 + "===",
            "raw_whitespace": "  " + pub_b64[:10] + " \n\t"
                              + pub_b64[10:] + "  ",
            "der_whitespace": base64.b64encode(der).decode()[:20]
                              + "\n" + base64.b64encode(der).decode()[20:],
            "mixed_alphabet": pub_b64.replace("+", "-", 1)
                              if "+" in pub_b64
                              else pub_b64.replace("/", "_", 1),
            "hex_lower": raw.hex(),
            "hex_upper": raw.hex().upper(),
            "hex_whitespace": raw.hex()[:32] + " " + raw.hex()[32:],
            "pad_bits": pad_bit_variant,
        }

    def test_retired_alternate_encodings_rejected(self):
        from relay import Relay, RelayError
        for name, variant in self.retired_variants(21).items():
            with self.subTest(encoding=name):
                relay = Relay(pow_zeros=0)
                self.register(relay, "agent.foo", 21)
                self.rotate(relay, "agent.foo", 21, 22)
                agent = relay.agents["agent.foo"]
                agent["retired_keys"] = [variant]
                payload = self.rotate_payload("agent.foo", 22, 21)
                seen_before = set(relay.seen)
                with self.assertRaises(RelayError) as ctx:
                    relay.rotate_key(payload)
                self.assertEqual((ctx.exception.code,
                                  ctx.exception.status),
                                 ("key_reuse", 409))
                self.assertEqual(set(relay.seen), seen_before)
                self.assertEqual(agent["public_key"], self.key(22)[1])
                # A fresh key still rotates, and the stored retired
                # list comes back canonical standard base64.
                self.rotate(relay, "agent.foo", 22, 23)
                self.assertEqual(agent["retired_keys"],
                                 [self.key(21)[1], self.key(22)[1]])

    def test_retired_junk_nonblocking_exact_match_rejected(self):
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 21)
        self.rotate(relay, "agent.foo", 21, 22)
        agent = relay.agents["agent.foo"]
        # Unparseable junk does not block a fresh rotation and is
        # preserved verbatim alongside the canonical retired keys.
        agent["retired_keys"] = ["!!!not-a-key!!!", "legacy-junk"]
        self.rotate(relay, "agent.foo", 22, 23)
        self.assertEqual(agent["public_key"], self.key(23)[1])
        self.assertEqual(agent["retired_keys"],
                         ["!!!not-a-key!!!", "legacy-junk",
                          self.key(22)[1]])
        # An entry that is exactly the submitted key string still
        # rejects, whatever the parser makes of it.
        agent["retired_keys"] = [self.key(24)[1]]
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 23, 24)
        self.assertEqual(ctx.exception.code, "key_reuse")

    def test_load_normalizes_retired_encodings(self):
        # _load rewrites every recognizable retired encoding to
        # canonical standard base64 (duplicates across encodings
        # collapse); junk is preserved verbatim.
        from relay import Relay, RelayError
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay.json")
            relay = Relay(pow_zeros=0, state_path=path)
            self.register(relay, "agent.foo", 31)
            self.rotate(relay, "agent.foo", 31, 32)
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            variants = self.retired_variants(31)
            state["agents"]["agent.foo"]["retired_keys"] = [
                variants["pem"], variants["hex_upper"],
                variants["der_b64url_no_pad"], "legacy-junk",
                variants["raw_whitespace"]]
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            loaded = Relay(pow_zeros=0, state_path=path)
            agent = loaded.agents["agent.foo"]
            self.assertEqual(agent["retired_keys"],
                             [self.key(31)[1], "legacy-junk"])
            with self.assertRaises(RelayError) as ctx:
                self.rotate(loaded, "agent.foo", 32, 31)
            self.assertEqual(ctx.exception.code, "key_reuse")
            self.rotate(loaded, "agent.foo", 32, 33)
            self.assertEqual(agent["retired_keys"],
                             [self.key(31)[1], "legacy-junk",
                              self.key(32)[1]])

    def test_wrapped_retired_entry_refused_no_nonce_burn(self):
        # A retired key wrapped in a dict/list (or any non-string
        # entry) must not compare unequal and rotate back in: the
        # rotation is refused as corrupt, before consuming nonces.
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 21)
        self.rotate(relay, "agent.foo", 21, 22)
        agent = relay.agents["agent.foo"]
        retired_b64 = self.key(21)[1]
        for wrapped in ([{"key": retired_b64}], [[retired_b64]],
                        [12345], [None]):
            agent["retired_keys"] = wrapped
            payload = self.rotate_payload("agent.foo", 22, 21)
            seen_before = set(relay.seen)
            for _ in range(2):
                with self.assertRaises(RelayError) as ctx:
                    relay.rotate_key(payload)
                self.assertEqual((ctx.exception.code,
                                  ctx.exception.status),
                                 ("internal_error", 500), wrapped)
                self.assertEqual(set(relay.seen), seen_before)
            self.assertEqual(agent["public_key"], self.key(22)[1])
        # Even a fresh target is refused while an entry is corrupt,
        # and the identical envelopes still work once the stored
        # shape is repaired -- proof no nonce was burned.
        agent["retired_keys"] = [{"key": retired_b64}]
        payload = self.rotate_payload("agent.foo", 22, 23)
        seen_before = set(relay.seen)
        with self.assertRaises(RelayError) as ctx:
            relay.rotate_key(payload)
        self.assertEqual((ctx.exception.code, ctx.exception.status),
                         ("internal_error", 500))
        self.assertEqual(set(relay.seen), seen_before)
        agent["retired_keys"] = [retired_b64]
        relay.rotate_key(payload)
        self.assertEqual(agent["public_key"], self.key(23)[1])
        self.assertEqual(agent["retired_keys"],
                         [retired_b64, self.key(22)[1]])

    def test_bare_string_and_tuple_fresh_rotation_appends(self):
        # Bare-string/tuple retired_keys normalize to a list: a
        # rotate-back is still key_reuse, and a fresh rotation
        # appends instead of crashing on str/tuple.append after
        # the nonces are consumed.
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 21)
        self.rotate(relay, "agent.foo", 21, 22)
        agent = relay.agents["agent.foo"]
        agent["retired_keys"] = self.key(21)[1]          # bare string
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 22, 21)
        self.assertEqual(ctx.exception.code, "key_reuse")
        self.rotate(relay, "agent.foo", 22, 23)          # fresh works
        self.assertEqual(agent["public_key"], self.key(23)[1])
        self.assertEqual(agent["retired_keys"],
                         [self.key(21)[1], self.key(22)[1]])
        agent["retired_keys"] = (self.key(21)[1], self.key(22)[1])
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 23, 21)
        self.assertEqual(ctx.exception.code, "key_reuse")
        self.rotate(relay, "agent.foo", 23, 24)          # fresh works
        self.assertEqual(agent["public_key"], self.key(24)[1])
        self.assertIsInstance(agent["retired_keys"], list)
        self.assertEqual(agent["retired_keys"],
                         [self.key(21)[1], self.key(22)[1],
                          self.key(23)[1]])

    def test_load_retired_keys_validation(self):
        # _load normalizes a bare-string retired_keys to a list and
        # rejects state whose retired_keys hold non-string entries
        # (rest.py leaves relay=None on a load error: fail closed).
        from relay import Relay, RelayError
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay.json")
            relay = Relay(pow_zeros=0, state_path=path)
            self.register(relay, "agent.foo", 31)
            self.rotate(relay, "agent.foo", 31, 32)
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            retired_b64 = self.key(31)[1]
            self.assertEqual(
                state["agents"]["agent.foo"]["retired_keys"],
                [retired_b64])
            for bad in ([{"key": retired_b64}], [[retired_b64]],
                        [12345], {"key": retired_b64}, 12345, None):
                tampered = json.loads(json.dumps(state))
                tampered["agents"]["agent.foo"]["retired_keys"] = bad
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(tampered, fh)
                with self.assertRaises(ValueError, msg=repr(bad)):
                    Relay(pow_zeros=0, state_path=path)
            tampered = json.loads(json.dumps(state))
            tampered["agents"]["agent.foo"]["retired_keys"] = retired_b64
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(tampered, fh)
            loaded = Relay(pow_zeros=0, state_path=path)
            agent = loaded.agents["agent.foo"]
            self.assertEqual(agent["retired_keys"], [retired_b64])
            with self.assertRaises(RelayError) as ctx:
                self.rotate(loaded, "agent.foo", 32, 31)
            self.assertEqual(ctx.exception.code, "key_reuse")
            self.rotate(loaded, "agent.foo", 32, 33)
            self.assertEqual(agent["retired_keys"],
                             [retired_b64, self.key(32)[1]])

    def audit_spellings(self, seed_byte):
        """Retired-key spellings from the final audit: recognized
        ones (SSH/JWK/any-label PEM/colon-hex/Latin-1) must count
        as that key; unreadable ones (percent/backslash/base85/
        decimal/UTF-16 dense) are key-like and fail closed."""
        _seed, pub_b64 = self.key(seed_byte)
        raw = base64.b64decode(pub_b64)
        der = bytes.fromhex("302a300506032b6570032100") + raw
        wire = ((11).to_bytes(4, "big") + b"ssh-ed25519"
                + (32).to_bytes(4, "big") + raw)
        recognized = {
            "ssh": "ssh-ed25519 " + base64.b64encode(wire).decode()
                   + " old@host",
            "jwk_json": json.dumps(
                {"kty": "OKP", "crv": "Ed25519",
                 "x": base64.urlsafe_b64encode(raw).decode()
                 .rstrip("=")}),
            "pem_any_label": ("-----BEGIN FOO BAR-----\n"
                              + base64.b64encode(der).decode()
                              + "\n-----END FOO BAR-----\n"),
            "colon_hex": ":".join(raw.hex()[i:i + 2]
                                  for i in range(0, 64, 2)),
            "latin1": raw.decode("latin-1"),
        }
        key_like = {
            "percent_hex": "".join(f"%{byte:02x}" for byte in raw),
            "backslash_x": "".join(f"\\x{byte:02x}" for byte in raw),
            "base85": base64.b85encode(raw).decode("ascii"),
            "decimal_list": str(list(raw)),
            "utf16be": "".join(
                chr((raw[i] << 8) | raw[i + 1])
                for i in range(0, 32, 2)),
            "utf16le": "".join(
                chr(raw[i] | (raw[i + 1] << 8))
                for i in range(0, 32, 2)),
        }
        return recognized, key_like

    def test_retired_audit_spellings_rotate_back_409(self):
        # Parser parity with passport/storage: every spelling of
        # the retired key blocks rotate-back with 409 key_reuse
        # and burns no nonce. Recognized spellings then allow a
        # fresh rotation (canonicalized); key-like unreadable
        # spellings fail closed for fresh targets too.
        from relay import Relay, RelayError
        recognized, key_like = self.audit_spellings(21)
        for name, spelling in {**recognized, **key_like}.items():
            with self.subTest(spelling=name):
                relay = Relay(pow_zeros=0)
                self.register(relay, "agent.foo", 21)
                self.rotate(relay, "agent.foo", 21, 22)
                agent = relay.agents["agent.foo"]
                agent["retired_keys"] = [spelling]
                payload = self.rotate_payload("agent.foo", 22, 21)
                seen_before = set(relay.seen)
                with self.assertRaises(RelayError) as ctx:
                    relay.rotate_key(payload)
                self.assertEqual((ctx.exception.code,
                                  ctx.exception.status),
                                 ("key_reuse", 409))
                self.assertEqual(set(relay.seen), seen_before)
                self.assertEqual(agent["public_key"], self.key(22)[1])
                if name in recognized:
                    self.rotate(relay, "agent.foo", 22, 23)
                    self.assertEqual(agent["retired_keys"],
                                     [self.key(21)[1],
                                      self.key(22)[1]])
                else:
                    with self.assertRaises(RelayError) as ctx:
                        self.rotate(relay, "agent.foo", 22, 23)
                    self.assertEqual((ctx.exception.code,
                                      ctx.exception.status),
                                     ("key_reuse", 409))
                    self.assertEqual(agent["public_key"],
                                     self.key(22)[1])

    def test_load_audit_spellings_canonicalize_or_reject(self):
        # _load: recognized spellings normalize to canonical
        # base64; key-like unreadable spellings reject the whole
        # state (rest.py leaves relay=None: fail closed); short
        # legacy junk still loads.
        from relay import Relay, RelayError
        recognized, key_like = self.audit_spellings(31)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay.json")
            relay = Relay(pow_zeros=0, state_path=path)
            self.register(relay, "agent.foo", 31)
            self.rotate(relay, "agent.foo", 31, 32)
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            for name, spelling in recognized.items():
                with self.subTest(spelling=name):
                    tampered = json.loads(json.dumps(state))
                    tampered["agents"]["agent.foo"]["retired_keys"] = [
                        spelling, "legacy-junk"]
                    with open(path, "w", encoding="utf-8") as fh:
                        json.dump(tampered, fh)
                    loaded = Relay(pow_zeros=0, state_path=path)
                    self.assertEqual(
                        loaded.agents["agent.foo"]["retired_keys"],
                        [self.key(31)[1], "legacy-junk"])
                    with self.assertRaises(RelayError) as ctx:
                        self.rotate(loaded, "agent.foo", 32, 31)
                    self.assertEqual(ctx.exception.status, 409)
            for name, spelling in key_like.items():
                with self.subTest(spelling=name):
                    tampered = json.loads(json.dumps(state))
                    tampered["agents"]["agent.foo"]["retired_keys"] = [
                        spelling]
                    with open(path, "w", encoding="utf-8") as fh:
                        json.dump(tampered, fh)
                    with self.assertRaises(ValueError):
                        Relay(pow_zeros=0, state_path=path)


    def test_load_normalizes_key_history_and_alternate_fields(self):
        # Final audit (relay _load): key_history/alternate/extra
        # fields normalize into retired_keys (decoy declared key
        # plus hidden comment material both count) and are
        # dropped; rotating to any of them is key_reuse.
        from relay import Relay, RelayError
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay.json")
            relay = Relay(pow_zeros=0, state_path=path)
            self.register(relay, "agent.foo", 31)
            self.rotate(relay, "agent.foo", 31, 32)
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            agent = state["agents"]["agent.foo"]
            agent["key_history"] = [
                {"key_id": "k1", "key": self.key(33)[1],
                 "comment": self.key(31)[1], "status": "revoked"},
                {"key_id": "k2", "key": self.key(32)[1],
                 "status": "active"}]
            agent["x"] = self.key(34)[1]
            agent["public_key_pem"] = self.key(34)[1]
            agent["comment"] = f"old {self.key(35)[1]}"
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            loaded = Relay(pow_zeros=0, state_path=path)
            agent = loaded.agents["agent.foo"]
            self.assertNotIn("key_history", agent)
            self.assertNotIn("x", agent)
            self.assertNotIn("public_key_pem", agent)
            for seed_byte in (31, 33, 34, 35):
                self.assertIn(self.key(seed_byte)[1],
                              agent["retired_keys"])
                with self.assertRaises(RelayError) as ctx:
                    self.rotate(loaded, "agent.foo", 32, seed_byte)
                self.assertEqual(ctx.exception.code, "key_reuse")
            self.rotate(loaded, "agent.foo", 32, 36)
            self.assertEqual(agent["public_key"], self.key(36)[1])

    def test_load_rejects_current_retired_in_history_and_bad_alt(self):
        from relay import Relay
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "relay.json")
            relay = Relay(pow_zeros=0, state_path=path)
            self.register(relay, "agent.foo", 31)
            self.rotate(relay, "agent.foo", 31, 32)
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            tampers = [
                # Current key hidden in a revoked entry's comment.
                {"key_history": [
                    {"key": self.key(33)[1],
                     "comment": self.key(32)[1],
                     "status": "revoked"}]},
                # Active history naming a different key.
                {"key_history": [
                    {"key": self.key(33)[1], "status": "active"}]},
                # Malformed history container / entry.
                {"key_history": 12345},
                {"key_history": [{"comment": self.key(31)[1],
                                  "status": "revoked"}]},
                # Key-like unparseable alternate material.
                {"x": "".join(
                    f"%{byte:02x}" for byte in
                    base64.b64decode(self.key(31)[1]))},
                {"public_key_pem": ["not-a-string"]},
            ]
            for tamper in tampers:
                with self.subTest(tamper=repr(tamper)[:50]):
                    tampered = json.loads(json.dumps(state))
                    tampered["agents"]["agent.foo"].update(tamper)
                    with open(path, "w", encoding="utf-8") as fh:
                        json.dump(tampered, fh)
                    with self.assertRaises(ValueError):
                        Relay(pow_zeros=0, state_path=path)

    def test_rotate_checks_history_alternate_and_extra_fields(self):
        # In-memory record (no _load normalization): rotate must
        # check key_history/alternate/extra fields itself, burn
        # no nonce on refusal, and normalize on fresh rotation.
        from relay import Relay, RelayError
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 51)
        agent = relay.agents["agent.foo"]
        agent["key_history"] = [
            {"key": self.key(52)[1], "thumbprint": self.key(53)[1],
             "status": "revoked"}]
        agent["public_key_pem"] = self.key(54)[1]
        agent["comment"] = f"old {self.key(55)[1]}"
        for target in (52, 53, 54, 55):
            payload = self.rotate_payload("agent.foo", 51, target)
            seen_before = set(relay.seen)
            with self.assertRaises(RelayError) as ctx:
                relay.rotate_key(payload)
            self.assertEqual(ctx.exception.code, "key_reuse")
            self.assertEqual(set(relay.seen), seen_before)
        self.rotate(relay, "agent.foo", 51, 56)
        self.assertNotIn("key_history", agent)
        self.assertNotIn("public_key_pem", agent)
        for seed_byte in (51, 52, 53, 54, 55):
            self.assertIn(self.key(seed_byte)[1],
                          agent["retired_keys"])

    def test_send_auth_current_retired_in_history_rejected(self):
        from relay import Relay, RelayError, make_envelope
        relay = Relay(pow_zeros=0)
        self.register(relay, "agent.foo", 41)
        self.register(relay, "agent.bar", 42)
        seed, _pub = self.key(41)
        # Current key hidden in a revoked entry's comment beside
        # a decoy declared key: send and signed-auth refuse,
        # burning no nonce.
        relay.agents["agent.foo"]["key_history"] = [
            {"key": self.key(43)[1], "comment": self.key(41)[1],
             "status": "revoked"}]
        env = make_envelope("message.send", "agent.foo",
                            "agent.bar", seed, body={"text": "hi"})
        seen_before = set(relay.seen)
        with self.assertRaises(RelayError) as ctx:
            relay.send(env)
        self.assertEqual((ctx.exception.code, ctx.exception.status),
                         ("unauthorized", 401))
        self.assertEqual(set(relay.seen), seen_before)
        auth = make_envelope("relay.inbox.read", "agent.foo",
                             "agent.velora", seed)
        with self.assertRaises(RelayError) as ctx:
            relay.inbox(auth)
        self.assertEqual(ctx.exception.code, "unauthorized")
        self.assertEqual(set(relay.seen), seen_before)
        # Rotation signed by the retired current key also refuses.
        with self.assertRaises(RelayError) as ctx:
            self.rotate(relay, "agent.foo", 41, 44)
        self.assertEqual(ctx.exception.code, "unauthorized")
        self.assertEqual(set(relay.seen), seen_before)
        # A comment naming a different retired key does not block
        # the current key sending.
        del relay.agents["agent.foo"]["key_history"]
        relay.agents["agent.foo"]["comment"] = (
            f"old {self.key(43)[1]}")
        result = relay.send(env)
        self.assertTrue(result["accepted"])


class JoinIdRejection(unittest.TestCase):
    def test_canonical_folds_homoglyphs_and_separators(self):
        self.assertEqual(canonical_agent_id("agent.foo-bar"),
                         canonical_agent_id("agent.f00_8ar"))
        self.assertEqual(canonical_agent_id("agent.alice"),
                         canonical_agent_id("agent.a11ce"))
        self.assertNotEqual(canonical_agent_id("agent.foo"),
                            canonical_agent_id("agent.bar"))
        self.assertIsNone(canonical_agent_id(""))
        self.assertIsNone(canonical_agent_id(None))

    def test_exact_existing_conflicts(self):
        rejection = join_id_rejection("agent.foo", {"agent.foo"}, set())
        self.assertEqual(rejection[:2], (409, "already_registered"))

    def test_exact_reserved_forbidden(self):
        rejection = join_id_rejection("agent.openai", set(), {"agent.openai"})
        self.assertEqual(rejection[:2], (403, "forbidden"))

    def test_exact_existing_wins_over_reserved(self):
        # Stored ids are also collected into the reserved set at
        # startup; re-joining one is a conflict, not a reservation hit.
        rejection = join_id_rejection("agent.foo", {"agent.foo"}, {"agent.foo"})
        self.assertEqual(rejection[:2], (409, "already_registered"))

    def test_canonical_collision_with_existing(self):
        rejection = join_id_rejection("agent.f-oo", {"agent.foo"}, set())
        self.assertEqual(rejection[:2], (409, "canonical_id_collision"))

    def test_canonical_collision_with_reserved(self):
        rejection = join_id_rejection("agent.0penai", set(), {"agent.openai"})
        self.assertEqual(rejection[:2], (409, "canonical_id_collision"))

    def test_canonical_collision_with_confusable_existing(self):
        # Cyrillic а in the existing id folds to Latin a.
        rejection = join_id_rejection("agent.admin", {"agent.аdmin"}, set())
        self.assertEqual(rejection[:2], (409, "canonical_id_collision"))

    def test_fresh_id_allowed(self):
        self.assertIsNone(join_id_rejection(
            "agent.newcomer", {"agent.foo"}, {"agent.openai"}))
        self.assertIsNone(join_id_rejection("agent.newcomer", None, None))


class StorageAgentMerge(unittest.TestCase):
    def setUp(self):
        self.store = SQLiteStore(":memory:")

    def tearDown(self):
        self.store.close()

    def test_reregister_unions_history_never_strips(self):
        # public_key must be valid material on fresh registration;
        # historical entries may still be legacy junk strings.
        key2 = base64.b64encode(bytes.fromhex(
                "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394")).decode()  # prime-order pubkey
        self.store.register_agent({
            "id": "agent.foo", "status": "active", "public_key": key2,
            "retired_keys": ["key1"],
            "key_history": [{"key": "key1", "status": "rotated"}]})
        supplied = {"id": "agent.foo", "status": "active",
                    "public_key": key2, "retired_keys": [],
                    "key_history": [{"key": key2, "status": "active"}]}
        stored = self.store.register_agent(supplied)
        self.assertEqual(stored["retired_keys"], ["key1"])
        self.assertEqual(stored["key_history"],
                         [{"key": "key1", "status": "rotated"},
                          {"key": key2, "status": "active"}])
        self.assertEqual(self.store.get_agent("agent.foo"), stored)
        # Caller's dict is not mutated by the merge.
        self.assertEqual(supplied["retired_keys"], [])
        # Re-registering the same document adds no duplicates.
        again = self.store.register_agent(dict(stored))
        self.assertEqual(again["retired_keys"], ["key1"])
        self.assertEqual(len(again["key_history"]), 2)

    def test_absent_history_in_supplied_keeps_existing(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "retired_keys": ["key1"],
            "key_history": [{"key": "key1", "status": "revoked"}]})
        stored = self.store.register_agent(
            {"id": "agent.foo", "status": "active", "name": "Foo"})
        self.assertEqual(stored["retired_keys"], ["key1"])
        self.assertEqual(stored["key_history"],
                         [{"key": "key1", "status": "revoked"}])

    def test_bare_string_history_unions_with_list(self):
        self.store.register_agent({"id": "agent.foo", "status": "active",
                                   "retired_keys": "key1"})
        stored = self.store.register_agent(
            {"id": "agent.foo", "status": "active",
             "retired_keys": ["key2"]})
        self.assertEqual(stored["retired_keys"], ["key1", "key2"])

    def test_rotation_active_entry_superseded_by_rotated(self):
        # Post-rotation record (identity key already key2 in the
        # store) re-registered with the full history: the stale
        # active key1 entry is superseded by its rotated entry.
        # Changing public_key itself via register_agent is rejected
        # (test_key_change_rejected_at_store_layer).
        key2 = base64.b64encode(bytes.fromhex(
                "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394")).decode()  # prime-order pubkey
        self.store.register_agent({
            "id": "agent.foo", "status": "active", "public_key": key2,
            "key_history": [{"key": "key1", "status": "active"}]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active", "public_key": key2,
            "key_history": [{"key": "key1", "status": "rotated"},
                            {"key": key2, "status": "active"}]})
        self.assertEqual(stored["key_history"],
                         [{"key": "key1", "status": "rotated"},
                          {"key": key2, "status": "active"}])

    def test_revoked_key_not_reactivated_by_supplied_active(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "key_history": [{"key": "key1", "status": "revoked"}]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": "key1",
                "key_history": [{"key": "key1", "status": "active"}]})
        stored = self.store.get_agent("agent.foo")
        self.assertEqual(stored["key_history"],
                         [{"key": "key1", "status": "revoked"}])
        self.assertNotIn("public_key", stored)

    def test_non_active_status_not_laundered(self):
        self.store.register_agent({"id": "agent.foo", "status": "suspended"})
        stored = self.store.register_agent(
            {"id": "agent.foo", "status": "active"})
        self.assertEqual(stored["status"], "suspended")
        self.assertEqual(self.store.get_agent("agent.foo")["status"],
                         "suspended")
        # Status column agrees: active-only listing hides it.
        self.assertEqual(self.store.list_agents(), [])
        self.assertEqual(
            [a["id"] for a in self.store.list_all_agents()], ["agent.foo"])

    def test_non_active_status_normalized_and_kept(self):
        self.store.register_agent({"id": "agent.foo", "status": " Revoked "})
        stored = self.store.register_agent(
            {"id": "agent.foo", "status": "active"})
        self.assertEqual(stored["status"], "revoked")

    def test_active_agent_can_be_suspended_by_reregister(self):
        self.store.register_agent({"id": "agent.foo", "status": "active"})
        stored = self.store.register_agent(
            {"id": "agent.foo", "status": "suspended"})
        self.assertEqual(stored["status"], "suspended")

    def test_new_agent_without_status_defaults_active(self):
        stored = self.store.register_agent({"id": "agent.foo"})
        self.assertEqual(stored["status"], "active")
        stored = self.store.register_agent(
            {"id": "agent.bar", "status": None})
        self.assertEqual(stored["status"], "active")

    def test_list_all_agents_no_cap_all_statuses(self):
        for i in range(110):
            self.store.register_agent({
                "id": f"agent.a{i:03d}",
                "status": "suspended" if i % 10 == 0 else "active"})
        self.assertEqual(len(self.store.list_agents()), 50)
        self.assertEqual(len(self.store.list_agents(limit=500)), 99)
        all_agents = self.store.list_all_agents()
        self.assertEqual(len(all_agents), 110)
        suspended = [a["id"] for a in all_agents
                     if a["status"] == "suspended"]
        self.assertEqual(len(suspended), 11)


# Raw Ed25519 material and its encodings: identity is the raw
# bytes, so PEM / DER b64 / raw b64 / raw b64url are one key.
# Real prime-order public keys (deterministic seeds 2/3/4), since
# fresh/recovery issuance now requires prime-order material; each
# base64 form contains + or / so the base64url form really differs.
RAW1 = bytes.fromhex(
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394")
RAW2 = bytes.fromhex(
    "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1")
RAW3 = bytes.fromhex(
    "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c")
# Order-8 small-order point (y not in the cheap {0, 1, p-1} subset,
# so only the prime-order check rejects it) and an order-4 point.
ORDER8 = bytes.fromhex(
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
ORDER4 = bytes(32)  # y=0
SPKI = bytes.fromhex("302a300506032b6570032100")

def pem_of(raw):
    return ("-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(SPKI + raw).decode()
            + "\n-----END PUBLIC KEY-----\n")

def der_of(raw):
    return base64.b64encode(SPKI + raw).decode()

def raw_b64(raw):
    return base64.b64encode(raw).decode()

def raw_b64url(raw):
    return base64.urlsafe_b64encode(raw).decode()


def ssh_wire(raw):
    return ((11).to_bytes(4, "big") + b"ssh-ed25519"
            + (32).to_bytes(4, "big") + raw)

def ssh_text(raw, comment="old@host"):
    return "ssh-ed25519 " + raw_b64(ssh_wire(raw)) + (
        " " + comment if comment else "")

def flipped_pad_bits(encoded):
    core = encoded.rstrip("=")
    alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789-_"
                if any(c in core for c in "-_") else
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789+/")
    return (core[:-1] + alphabet[alphabet.index(core[-1]) ^ 1]
            + encoded[len(core):])

def tolerant_spellings(raw):
    """Every tolerant spelling of one retired key (string forms)."""
    der = SPKI + raw
    body = der_of(raw)
    return {
        "hex_lower": raw.hex(),
        "hex_upper": raw.hex().upper(),
        "hex_0x": "0x" + raw.hex(),
        "der_hex": der.hex(),
        "der_hex_0x_upper": "0X" + der.hex().upper(),
        "hex_colons": ":".join(raw.hex()[i:i + 2]
                               for i in range(0, 64, 2)),
        "hex_split_zero_width": raw.hex()[:16] + " \u200b\t"
        + raw.hex()[16:40] + "\n" + raw.hex()[40:],
        "b64_whitespace": "  " + raw_b64(raw)[:10] + " \n\t"
        + raw_b64(raw)[10:] + "  ",
        "b64_zero_width": raw_b64(raw)[:12] + "\u200b\ufeff"
        + raw_b64(raw)[12:],
        "b64_excess_padding": raw_b64(raw) + "===",
        "b64url_excess_padding": raw_b64url(raw) + "====",
        "b64_flipped_pad_bits": flipped_pad_bits(raw_b64(raw)),
        "der_flipped_pad_bits": flipped_pad_bits(body),
        "b64_mixed_alphabet": raw_b64(raw).replace("+", "-", 1),
        "pem_headers": ("-----BEGIN PUBLIC KEY-----\n"
                        "Proc-Type: 4,ENCRYPTED\n"
                        "Comment: old key\n\n"
                        + body[:32] + "\n" + body[32:]
                        + "\n-----END PUBLIC KEY-----\n"),
        "pem_ed25519_label": ("-----BEGIN ED25519 PUBLIC KEY-----\n"
                              + body
                              + "\n-----END ED25519 PUBLIC KEY-----\n"),
        "pem_lowercase_label": ("-----begin public key-----\n" + body
                                + "\n-----end public key-----\n"),
        "pem_any_label": ("-----BEGIN FOO BAR-----\n" + body
                          + "\n-----END FOO BAR-----\n"),
        "pem_mismatched_label": (
            "-----BEGIN ED25519 PUBLIC KEY-----\n" + body
            + "\n-----END PUBLIC KEY-----\n"),
        "pem_missing_end": ("-----BEGIN PUBLIC KEY-----\n" + body
                            + "\n"),
        "pem_body_excess_padding": (
            "-----BEGIN PUBLIC KEY-----\n" + body + "===\n"
            "-----END PUBLIC KEY-----"),
        "pem_no_newlines": pem_of(raw).replace("\n", ""),
        "pem_raw_body": ("-----BEGIN PUBLIC KEY-----\n" + raw_b64(raw)
                         + "\n-----END PUBLIC KEY-----\n"),
        "ssh_comment": ssh_text(raw),
        "ssh_no_comment": ssh_text(raw, comment=""),
        "ssh_excess_padding": "ssh-ed25519 " + raw_b64(ssh_wire(raw))
        + "=== old@host",
        "ssh_bare_wire_b64": raw_b64(ssh_wire(raw)),
        "ssh_wire_hex": ssh_wire(raw).hex(),
        "jwk_json": json.dumps({"kty": "OKP", "crv": "Ed25519",
                                "x": raw_b64url(raw).rstrip("=")}),
        "jwk_json_x_hex": json.dumps({"kty": "OKP", "crv": "Ed25519",
                                      "x": raw.hex()}),
        "b64_of_pem": raw_b64(pem_of(raw).encode()),
        "b64_of_hex": raw_b64(raw.hex().encode()),
        "b64_of_ssh_text": raw_b64(ssh_text(raw).encode()),
    }


class StorageKeyMaterial(unittest.TestCase):
    def setUp(self):
        self.store = SQLiteStore(":memory:")

    def tearDown(self):
        self.store.close()

    def seed_legacy_agent(self, document):
        # A pre-fix row already in the DB (fresh register_agent now
        # rejects junk identity keys, so legacy junk is seeded
        # directly, as a restart would find it).
        self.store._conn.execute(
            "INSERT INTO agents(id,document,status,updated_at)"
            " VALUES(?,?,?,?)",
            (document["id"], json.dumps(document),
             document.get("status", "active"), "2026-12-24T00:00:00Z"))

    def test_same_key_other_encoding_reregister_keeps_existing(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW1)})
        for encoding in (der_of(RAW1), raw_b64(RAW1),
                         raw_b64url(RAW1), raw_b64(RAW1).rstrip("=")):
            stored = self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": encoding})
            self.assertEqual(stored["public_key"], pem_of(RAW1))

    def test_key_change_rejected_at_store_layer(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW1)})
        for supplied in (pem_of(RAW2), raw_b64(RAW2), "junk-key"):
            with self.assertRaises(ValueError) as ctx:
                self.store.register_agent({
                    "id": "agent.foo", "status": "active",
                    "public_key": supplied})
            self.assertEqual(str(ctx.exception),
                             "key_change_requires_rotate")
        self.assertEqual(self.store.get_agent("agent.foo")["public_key"],
                         pem_of(RAW1))

    def test_supplied_absent_key_keeps_existing(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW1)})
        for supplied in ({"id": "agent.foo", "status": "active"},
                         {"id": "agent.foo", "status": "active",
                          "public_key": None},
                         {"id": "agent.foo", "status": "active",
                          "public_key": ""}):
            stored = self.store.register_agent(supplied)
            self.assertEqual(stored["public_key"], pem_of(RAW1))

    def test_suspended_retired_swap_rejected_any_encoding(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "suspended",
            "public_key": pem_of(RAW2),
            "retired_keys": [pem_of(RAW1)],
            "key_history": [{"key": pem_of(RAW1), "status": "revoked"},
                            {"key": pem_of(RAW2), "status": "active"}]})
        for encoding in (raw_b64(RAW1), raw_b64url(RAW1), der_of(RAW1)):
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": "agent.foo", "status": "active",
                    "public_key": encoding})
        stored = self.store.get_agent("agent.foo")
        self.assertEqual((stored["status"], stored["public_key"]),
                         ("suspended", pem_of(RAW2)))

    def test_revoked_pem_active_raw_entry_dropped_key_kept(self):
        # Revoked material recorded as PEM; supplied history tries
        # to re-activate the same material as raw b64. The active
        # entry is dropped, the revoked entry survives, and the
        # identity key stays the non-retired RAW2.
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW2),
            "key_history": [{"key": pem_of(RAW1), "status": "revoked"}]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "key_history": [{"key": raw_b64(RAW1), "status": "active"}]})
        self.assertEqual(stored["key_history"],
                         [{"key": pem_of(RAW1), "status": "revoked"}])
        self.assertEqual(stored["public_key"], pem_of(RAW2))

    def test_revoked_pem_supplied_public_key_raw_rejected(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "key_history": [{"key": pem_of(RAW1), "status": "revoked"}]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64url(RAW1),
                "key_history": [{"key": raw_b64(RAW1),
                                 "status": "active"}]})
        stored = self.store.get_agent("agent.foo")
        self.assertNotIn("public_key", stored)
        self.assertEqual(stored["key_history"],
                         [{"key": pem_of(RAW1), "status": "revoked"}])

    def test_retired_keys_dedupe_across_encodings(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW3),
            "retired_keys": [pem_of(RAW1)]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW3),
            "retired_keys": [raw_b64url(RAW1), der_of(RAW2)]})
        self.assertEqual(stored["retired_keys"],
                         [pem_of(RAW1), der_of(RAW2)])

    def test_supplied_active_history_other_key_marked_rotated(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW1),
            "key_history": [{"key": pem_of(RAW1), "status": "active"}]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "key_history": [{"key": raw_b64(RAW2), "status": "active"}]})
        self.assertEqual(stored["public_key"], pem_of(RAW1))
        self.assertEqual(stored["key_history"],
                         [{"key": pem_of(RAW1), "status": "active"},
                          {"key": raw_b64(RAW2), "status": "rotated"}])

    def test_supplied_history_retiring_current_key_rejected(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW1)})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "retired_keys": [raw_b64(RAW1)]})
        self.assertNotIn("retired_keys",
                         self.store.get_agent("agent.foo"))

    def test_absent_or_junk_existing_key_recovery(self):
        # Keyless existing record: valid non-retired key may be set.
        self.store.register_agent({"id": "agent.foo", "status": "active"})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW1)})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Junk existing key (legacy row): valid key recovers,
        # junk / small-order / ambiguous keys do not.
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "public_key": "junk-key"})
        small_order = raw_b64(bytes(31) + b"\x80")  # y=0, sign=1
        for supplied in ("other-junk", small_order, {},
                         {"algorithm": "rsa", "key": raw_b64(RAW2)},
                         {"key": raw_b64(RAW2),
                          "public_key": "junk-key"}):
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": "agent.bar", "status": "active",
                    "public_key": supplied})
            self.assertEqual(
                self.store.get_agent("agent.bar")["public_key"],
                "junk-key")
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": pem_of(RAW2)})
        self.assertEqual(stored["public_key"], pem_of(RAW2))
        # Keyless existing record: junk key is not recovery.
        self.store.register_agent({"id": "agent.baz", "status": "active"})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.baz", "status": "active",
                "public_key": "junk-key"})

    def test_new_agent_public_key_in_own_retired_rejected(self):
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64(RAW1),
                "retired_keys": [pem_of(RAW1)]})
        self.assertIsNone(self.store.get_agent("agent.foo"))

    def test_checked_raw_rejects_small_order_y_any_sign(self):
        p = 2 ** 255 - 19
        for y in (0, 1, p - 1, p, p + 1, 2 ** 255 - 1):
            for sign in (0, 1):
                raw = bytearray(y.to_bytes(32, "little"))
                raw[31] |= sign << 7
                self.assertIsNone(_ed25519_raw(bytes(raw)), (y, sign))
                self.assertIsNone(
                    _ed25519_raw(raw_b64(bytes(raw))), (y, sign))
        self.assertEqual(_ed25519_raw(RAW1), RAW1)
        self.assertEqual(_ed25519_raw(raw_b64(RAW1)), RAW1)

    def test_fresh_unparseable_or_ambiguous_public_key_rejected(self):
        cases = [
            "not-a-key",
            # Conflicting dict: key and public_key carry different
            # valid material -- ambiguous identity, never issued.
            {"key": raw_b64(RAW1), "public_key": raw_b64(RAW2)},
            {"key": raw_b64(RAW1), "public_key": "not-a-key"},
            {"algorithm": "ed25519"},                 # no key at all
            {"algorithm": "rsa", "key": raw_b64(RAW1)},
            {},
            12345,
            [raw_b64(RAW1)],
        ]
        for supplied in cases:
            with self.subTest(supplied=repr(supplied)):
                with self.assertRaises(ValueError) as ctx:
                    self.store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": supplied})
                self.assertEqual(str(ctx.exception),
                                 "invalid_public_key")
                self.assertIsNone(self.store.get_agent("agent.foo"))
        # Unambiguous dict forms still register: passport-style,
        # and key/public_key naming the same material in two
        # encodings.
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": {"algorithm": "ed25519",
                           "key": pem_of(RAW1)}})
        self.assertEqual(stored["public_key"]["key"], pem_of(RAW1))
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": {"key": raw_b64(RAW2),
                           "public_key": pem_of(RAW2)}})
        self.assertEqual(stored["public_key"]["key"], raw_b64(RAW2))
        # Keyless fresh registration stays allowed.
        stored = self.store.register_agent(
            {"id": "agent.baz", "status": "active",
             "public_key": None})
        self.assertEqual(stored["status"], "active")

    def test_fresh_small_order_public_key_rejected(self):
        p = 2 ** 255 - 19
        for y in (0, 1, p - 1, p):
            for sign in (0, 1):
                raw = bytearray(y.to_bytes(32, "little"))
                raw[31] |= sign << 7
                for supplied in (raw_b64(bytes(raw)),
                                 pem_of(bytes(raw))):
                    with self.subTest(y=y, sign=sign):
                        with self.assertRaises(ValueError):
                            self.store.register_agent({
                                "id": "agent.foo", "status": "active",
                                "public_key": supplied})
                        self.assertIsNone(
                            self.store.get_agent("agent.foo"))

    def test_prime_order_at_fresh_and_recovery_issuance(self):
        # Order-8 (not in the cheap y subset), order-4 and an
        # off-curve point must never be issued: not fresh, not as
        # recovery for a keyless or junk-key legacy record, in any
        # encoding or dict field spelling.
        off_curve = bytes([2] * 32)
        for raw in (ORDER8, ORDER4, off_curve):
            for supplied in (raw_b64(raw), raw_b64url(raw),
                             der_of(raw), pem_of(raw),
                             {"algorithm": "ed25519",
                              "key": pem_of(raw)},
                             {"publicKey": raw_b64(raw)},
                             {"pem": pem_of(raw)}):
                with self.subTest(supplied=repr(supplied)[:60]):
                    with self.assertRaises(ValueError) as ctx:
                        self.store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": supplied})
                    self.assertEqual(str(ctx.exception),
                                     "invalid_public_key")
                    self.assertIsNone(self.store.get_agent("agent.foo"))
        # Keyless existing record: order-8 is not recovery, a
        # prime-order key is.
        self.store.register_agent({"id": "agent.foo", "status": "active"})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": pem_of(ORDER8)})
        self.assertNotIn("public_key", self.store.get_agent("agent.foo"))
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW1)})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Junk-key legacy record: same rule.
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "public_key": "junk-key"})
        for supplied in (raw_b64(ORDER8), pem_of(ORDER4)):
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": "agent.bar", "status": "active",
                    "public_key": supplied})
            self.assertEqual(
                self.store.get_agent("agent.bar")["public_key"],
                "junk-key")
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": pem_of(RAW2)})
        self.assertEqual(stored["public_key"], pem_of(RAW2))
        # Legacy order-8 identity key: a prime-order replacement
        # recovers it (it was never a valid identity), while
        # re-supplying the same order-8 material changes nothing.
        self.seed_legacy_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(ORDER8)})
        stored = self.store.register_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(ORDER8)})
        self.assertEqual(stored["public_key"], raw_b64(ORDER8))
        stored = self.store.register_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(RAW3)})
        self.assertEqual(stored["public_key"], raw_b64(RAW3))

    def test_malformed_history_containers_fail_closed(self):
        # Retired material must not hide in a malformed container:
        # nested list, dict-of-entries, int, empty dict, key as a
        # list/dict/int, non-string status -- supplied or already
        # stored, both history fields, nothing stored on failure.
        malformed = [
            [[raw_b64(RAW1)]],
            [[{"key": raw_b64(RAW1)}]],
            [{"key": [raw_b64(RAW1)]}],
            [{"key": {"nested": raw_b64(RAW1)}}],
            [{"publicKey": 12345}],
            [{"pem": [pem_of(RAW1)]}],
            [{}],
            [{"status": "revoked"}],
            [{"material": raw_b64(RAW1)}],
            [12345],
            [None],
            [True],
            12345,
            {"a": {"key": raw_b64(RAW1)},
             "b": {"key": raw_b64(RAW2)}},
            {"entries": [{"key": raw_b64(RAW1)}]},
            (raw_b64(RAW1),),
            [{"key": raw_b64(RAW1), "status": 12345}],
            [{"key": raw_b64(RAW1), "algorithm": 12345}],
        ]
        for field in ("retired_keys", "key_history"):
            for value in malformed:
                with self.subTest(field=field, value=repr(value)[:60]):
                    with self.assertRaises(ValueError) as ctx:
                        self.store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW2), field: value})
                    self.assertEqual(str(ctx.exception),
                                     f"invalid_{field}")
                    self.assertIsNone(self.store.get_agent("agent.foo"))
        # Malformed supplied history on an existing agent: rejected,
        # stored record untouched.
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": [raw_b64(RAW1)]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "retired_keys": [[raw_b64(RAW3)]]})
        self.assertEqual(self.store.get_agent("agent.foo")
                         ["retired_keys"], [raw_b64(RAW1)])
        # Malformed already-stored history (legacy row): even a
        # clean supplied document fails closed instead of merging
        # past the hidden material.
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": [[raw_b64(RAW1)]]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.bar", "status": "active",
                "public_key": raw_b64(RAW2)})
        self.assertEqual(self.store.get_agent("agent.bar")
                         ["retired_keys"], [[raw_b64(RAW1)]])

    def test_history_alternate_fields_are_material(self):
        # publicKey/pem are material fields: retired material
        # recorded there blocks re-use, conflicting fields reject,
        # agreeing fields (same material, any encoding) are fine.
        for entry in ({"publicKey": raw_b64(RAW1)},
                      {"pem": pem_of(RAW1)},
                      {"key": raw_b64(RAW1), "publicKey": pem_of(RAW1)},
                      {"public_key": der_of(RAW1), "pem": pem_of(RAW1)}):
            with self.subTest(entry=repr(entry)[:60]):
                with self.assertRaises(ValueError):
                    self.store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": raw_b64(RAW1),
                        "retired_keys": [entry]})
                self.assertIsNone(self.store.get_agent("agent.foo"))
        # Keyless record with publicKey-retired material: supplying
        # that key (any encoding) is historical re-use.
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "key_history": [{"publicKey": pem_of(RAW1),
                             "status": "revoked"}]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64url(RAW1)})
        self.assertNotIn("public_key", self.store.get_agent("agent.foo"))
        # Conflicting material fields reject, in history and in a
        # dict public_key alike.
        for document in (
                {"retired_keys": [{"key": raw_b64(RAW1),
                                   "publicKey": raw_b64(RAW2)}]},
                {"key_history": [{"pem": pem_of(RAW1),
                                  "public_key": raw_b64(RAW2),
                                  "status": "revoked"}]},
                {"retired_keys": [{"key": "junk-a",
                                   "publicKey": "junk-b"}]},
                {"public_key": {"key": raw_b64(RAW1),
                                "publicKey": raw_b64(RAW2)}},
                {"public_key": {"pem": pem_of(RAW1),
                                "key": "junk"}}):
            with self.subTest(document=repr(document)[:60]):
                with self.assertRaises(ValueError):
                    self.store.register_agent({
                        "id": "agent.bar", "status": "active",
                        **document})
                self.assertIsNone(self.store.get_agent("agent.bar"))
        # Agreeing alternate-field dict public_key registers.
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": {"publicKey": raw_b64(RAW2),
                           "pem": pem_of(RAW2)}})
        self.assertEqual(stored["public_key"]["publicKey"],
                         raw_b64(RAW2))

    def test_legacy_junk_history_strings_preserved(self):
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": ["legacy-junk", {"key": "also-junk"}],
            "key_history": [{"key": "old-junk", "status": "revoked"}]})
        self.assertEqual(stored["retired_keys"],
                         ["legacy-junk", {"key": "also-junk"}])
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW2)})
        self.assertEqual(stored["retired_keys"],
                         ["legacy-junk", {"key": "also-junk"}])
        self.assertEqual(stored["key_history"],
                         [{"key": "old-junk", "status": "revoked"}])


class StorageTolerantRetiredRecognition(unittest.TestCase):
    """Retired/non-active/alternate/stored material is recognized
    in every tolerant spelling and field (passport/vap/relay
    parity); issuance of a supplied key stays strict prime-order;
    key-like unparseable retired material fails closed, including
    agent_keys rows."""
    def setUp(self):
        self.store = SQLiteStore(":memory:")

    def tearDown(self):
        self.store.close()

    def seed_legacy_agent(self, document):
        self.store._conn.execute(
            "INSERT INTO agents(id,document,status,updated_at)"
            " VALUES(?,?,?,?)",
            (document["id"], json.dumps(document),
             document.get("status", "active"), "2026-12-24T00:00:00Z"))

    def seed_key_row(self, agent_id, public_key, status):
        self.store._conn.execute(
            "INSERT INTO agent_keys(agent_id,public_key,status,"
            "created_at) VALUES(?,?,?,?)",
            (agent_id, public_key, status, "2026-12-24T00:00:00Z"))

    def test_every_spelling_retired_blocks_reuse(self):
        for name, spelling in tolerant_spellings(RAW1).items():
            with self.subTest(spelling=name):
                store = SQLiteStore(":memory:")
                try:
                    # Fresh key beside its own retired spelling is
                    # re-activation, whatever the spelling.
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW1),
                            "retired_keys": [spelling]})
                    self.assertIsNone(store.get_agent("agent.foo"))
                    # Keyless record carrying the retired spelling:
                    # recovery to that key is blocked, recovery to
                    # a fresh strict key works.
                    store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "retired_keys": [spelling]})
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": pem_of(RAW1)})
                    stored = store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": raw_b64(RAW2)})
                    self.assertEqual(stored["public_key"],
                                     raw_b64(RAW2))
                    self.assertEqual(stored["retired_keys"],
                                     [spelling])
                finally:
                    store.close()

    def test_dense_byte_string_retired_recognized_or_closed(self):
        # 32-char Latin-1 spelling of RAW1 is recognized retired
        # material; 16-char UTF-16-codepoint spellings are dense
        # key-like material and fail closed on registration.
        latin1 = RAW1.decode("latin-1")
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64(RAW1),
                "retired_keys": [latin1]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": [latin1]})
        self.assertEqual(stored["retired_keys"], [latin1])
        for name, spelling in {
                "utf16be": "".join(
                    chr((RAW1[i] << 8) | RAW1[i + 1])
                    for i in range(0, 32, 2)),
                "utf16le": "".join(
                    chr(RAW1[i] | (RAW1[i + 1] << 8))
                    for i in range(0, 32, 2))}.items():
            with self.subTest(spelling=name):
                store = SQLiteStore(":memory:")
                try:
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW2),
                            "retired_keys": [spelling]})
                    self.assertIsNone(store.get_agent("agent.foo"))
                finally:
                    store.close()

    def test_tolerant_spellings_not_issued(self):
        spellings = tolerant_spellings(RAW1)
        for name in ("hex_lower", "hex_0x", "der_hex",
                     "b64_whitespace", "b64_zero_width",
                     "b64_excess_padding", "b64_flipped_pad_bits",
                     "pem_headers", "pem_ed25519_label",
                     "pem_any_label", "ssh_comment",
                     "ssh_bare_wire_b64", "jwk_json"):
            with self.subTest(spelling=name):
                with self.assertRaises(ValueError) as ctx:
                    self.store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": spellings[name]})
                self.assertEqual(str(ctx.exception),
                                 "invalid_public_key")
                self.assertIsNone(self.store.get_agent("agent.foo"))
        # Nor as recovery for a keyless record.
        self.store.register_agent({"id": "agent.foo",
                                   "status": "active"})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": RAW1.hex()})
        self.assertNotIn("public_key",
                         self.store.get_agent("agent.foo"))
        # A stored current key spelled tolerantly is still that
        # key: replacing it is a key change, supplying it strictly
        # keeps the stored spelling.
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "public_key": RAW1.hex()})
        with self.assertRaises(ValueError) as ctx:
            self.store.register_agent({
                "id": "agent.bar", "status": "active",
                "public_key": raw_b64(RAW2)})
        self.assertEqual(str(ctx.exception),
                         "key_change_requires_rotate")
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": pem_of(RAW1)})
        self.assertEqual(stored["public_key"], RAW1.hex())

    def test_alternate_fields_everywhere(self):
        entries = [
            {"publicKey": RAW1.hex()},
            {"pem": ssh_text(RAW1)},
            {"x": raw_b64url(RAW1)},
            {"kty": "OKP", "crv": "Ed25519", "x": raw_b64url(RAW1)},
            {"key": {"kty": "OKP", "crv": "Ed25519",
                     "x": raw_b64url(RAW1)}},
            {"key": pem_of(RAW1), "publicKey": RAW1.hex(),
             "x": raw_b64url(RAW1)},
        ]
        for entry in entries:
            with self.subTest(entry=repr(entry)[:50]):
                store = SQLiteStore(":memory:")
                try:
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW1),
                            "retired_keys": [entry]})
                    store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "key_history": [{**entry,
                                         "status": "revoked"}]})
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW1)})
                finally:
                    store.close()
        # Conflicting alternate fields fail closed.
        for entry in ({"key": pem_of(RAW2), "publicKey": RAW1.hex()},
                      {"pem": pem_of(RAW1), "x": raw_b64url(RAW2)},
                      {"key": pem_of(RAW1), "pem": "not-a-key"}):
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": "agent.foo", "status": "active",
                    "public_key": raw_b64(RAW2),
                    "retired_keys": [entry]})
        self.assertIsNone(self.store.get_agent("agent.foo"))
        # Top-level publicKey/pem/x: disagreeing or alternate-only
        # registration is rejected; agreeing alternate (any
        # spelling) registers.
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64(RAW2),
                "publicKey": RAW1.hex()})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "publicKey": pem_of(RAW1)})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW1), "pem": ssh_text(RAW1),
            "x": RAW1.hex()})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Stored alternate-only material is the current key:
        # a different supplied key is a key change, the same key
        # supplied strictly canonicalizes the identity field.
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "publicKey": RAW1.hex()})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.bar", "status": "active",
                "public_key": raw_b64(RAW2)})
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": raw_b64(RAW1)})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Stored alternate material disagreeing with the stored
        # public_key fails closed even on same-key re-register.
        self.seed_legacy_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(RAW1), "pem": RAW2.hex()})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.baz", "status": "active",
                "public_key": raw_b64(RAW1)})
        # Dict public_key JWK form: x must be a strict encoding
        # for issuance, and every field must be strict.
        stored = self.store.register_agent({
            "id": "agent.jwk", "status": "active",
            "public_key": {"kty": "OKP", "crv": "Ed25519",
                           "x": raw_b64url(RAW2)}})
        self.assertEqual(stored["public_key"]["x"], raw_b64url(RAW2))
        for supplied in ({"kty": "OKP", "crv": "Ed25519",
                          "x": RAW1.hex()},
                         {"kty": "EC", "crv": "Ed25519",
                          "x": raw_b64url(RAW1)},
                         {"key": raw_b64(RAW1), "x": RAW1.hex()}):
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": "agent.jwk2", "status": "active",
                    "public_key": supplied})
            self.assertIsNone(self.store.get_agent("agent.jwk2"))

    def test_key_like_unparseable_retired_fail_closed(self):
        junk = {
            "off_curve_b64": raw_b64(bytes([2] * 32)),
            "small_order_hex": bytes(32).hex(),
            "zero_b64": "A" * 43 + "=",
            "pem_junk_body": ("-----BEGIN PUBLIC KEY-----\n"
                              + "A" * 60
                              + "\n-----END PUBLIC KEY-----\n"),
            "ssh_junk_token": "ssh-ed25519 " + "A" * 68 + " old@host",
            "jwk_junk_x": json.dumps(
                {"kty": "OKP", "crv": "Ed25519", "x": "A" * 43}),
            "long_b64_wrong_length": "A" * 40,
            "mangled_b64": raw_b64(RAW1)[:20] + "!"
            + raw_b64(RAW1)[21:],
            # Unreadable spellings of the retired RAW1 key whose
            # alphabets are mostly NOT base64 characters: any
            # unparseable material >= 40 compact chars fails
            # closed, regardless of base64 ratio.
            "percent_hex": "".join(
                f"%{byte:02x}" for byte in RAW1),
            "backslash_x": "".join(
                f"\\x{byte:02x}" for byte in RAW1),
            "unicode_escape": "".join(
                f"\\u{byte:04x}" for byte in RAW1),
            "octal_escape": "".join(
                f"\\{byte:03o}" for byte in RAW1),
            "base85": base64.b85encode(RAW1).decode("ascii"),
            "ascii85": base64.a85encode(RAW1).decode("ascii"),
            "decimal_list": str(list(RAW1)),
            "decimal_csv": ",".join(str(byte) for byte in RAW1),
            "html_entity": "".join(
                f"&#{byte};" for byte in RAW1),
            "long_plain_junk":
                "old key, do not use!! (rotated 2026, ask admin...)",
            "exactly_40_punct": "!" * 40,
        }
        for name, value in junk.items():
            with self.subTest(junk=name):
                store = SQLiteStore(":memory:")
                try:
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW2),
                            "retired_keys": [value]})
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW2),
                            "key_history": [{"key": value,
                                             "status": "rotated"}]})
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW2),
                            "retired_keys": [{"x": value}]})
                    self.assertIsNone(store.get_agent("agent.foo"))
                finally:
                    store.close()
        # Already-stored key-like retired material fails closed
        # on re-register; short legacy junk is preserved.
        self.seed_legacy_agent({
            "id": "agent.foo", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": [junk["off_curve_b64"]]})
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64(RAW2)})
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": ["legacy-secret-not-a-key!"]})
        self.assertEqual(stored["retired_keys"],
                         ["legacy-secret-not-a-key!"])
        # Already-stored unreadable-spelling retired material
        # (percent-hex / decimal list) likewise fails closed on
        # re-register; 39 compact chars is still short junk.
        for name in ("percent_hex", "decimal_list", "base85"):
            with self.subTest(stored_junk=name):
                agent_id = f"agent.stored-{name}"
                self.seed_legacy_agent({
                    "id": agent_id, "status": "active",
                    "public_key": raw_b64(RAW2),
                    "retired_keys": [junk[name]]})
                with self.assertRaises(ValueError):
                    self.store.register_agent({
                        "id": agent_id, "status": "active",
                        "public_key": raw_b64(RAW2)})
        stored = self.store.register_agent({
            "id": "agent.short39", "status": "active",
            "public_key": raw_b64(RAW2),
            "retired_keys": ["!" * 39]})
        self.assertEqual(stored["retired_keys"], ["!" * 39])
        # A key-like active history entry that is not the current
        # key becomes retired in the union and fails closed; a
        # short-junk active entry is marked rotated and kept.
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.baz", "status": "active",
                "public_key": raw_b64(RAW2),
                "key_history": [{"key": junk["off_curve_b64"],
                                 "status": "active"}]})
        stored = self.store.register_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(RAW2),
            "key_history": [{"key": "old-junk", "status": "active"}]})
        self.assertEqual(stored["key_history"],
                         [{"key": "old-junk", "status": "rotated"}])

    def test_agent_keys_rows_any_spelling_block_recovery(self):
        for name, spelling in tolerant_spellings(RAW1).items():
            with self.subTest(spelling=name):
                store = SQLiteStore(":memory:")
                try:
                    store._conn.execute(
                        "INSERT INTO agents(id,document,status,"
                        "updated_at) VALUES(?,?,?,?)",
                        ("agent.foo",
                         json.dumps({"id": "agent.foo",
                                     "status": "active",
                                     "public_key": "junk-key"}),
                         "active", "2026-12-24T00:00:00Z"))
                    store._conn.execute(
                        "INSERT INTO agent_keys(agent_id,public_key,"
                        "status,created_at) VALUES(?,?,?,?)",
                        ("agent.foo", spelling, "revoked",
                         "2026-12-24T00:00:00Z"))
                    with self.assertRaises(ValueError):
                        store.register_agent({
                            "id": "agent.foo", "status": "active",
                            "public_key": raw_b64(RAW1)})
                    stored = store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": raw_b64(RAW2)})
                    self.assertEqual(stored["public_key"],
                                     raw_b64(RAW2))
                finally:
                    store.close()
        # Revoked row blocks recovery even when an active row
        # spells the same material; same-current re-register with
        # that artifact still works.
        self.seed_legacy_agent({
            "id": "agent.foo", "status": "active",
            "public_key": "junk-key"})
        self.seed_key_row("agent.foo", RAW1.hex(), " Revoked ")
        self.seed_key_row("agent.foo", raw_b64(RAW1), "active")
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "public_key": raw_b64(RAW1)})
        self.seed_legacy_agent({
            "id": "agent.bar", "status": "active",
            "public_key": raw_b64(RAW1)})
        self.seed_key_row("agent.bar", RAW1.hex(), "revoked")
        self.seed_key_row("agent.bar", raw_b64(RAW1), "active")
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": pem_of(RAW1)})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Active row in a tolerant spelling is the current key
        # for recovery: a different key is blocked, that key
        # recovers.
        self.seed_legacy_agent({
            "id": "agent.baz", "status": "active",
            "public_key": "junk-key"})
        self.seed_key_row("agent.baz", ssh_text(RAW1), "active")
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.baz", "status": "active",
                "public_key": raw_b64(RAW2)})
        stored = self.store.register_agent({
            "id": "agent.baz", "status": "active",
            "public_key": raw_b64(RAW1)})
        self.assertEqual(stored["public_key"], raw_b64(RAW1))
        # Key-like unparseable rows fail closed: revoked row
        # blocks recovery to any key, unrelated active row blocks
        # same-key re-register.
        self.seed_legacy_agent({
            "id": "agent.qux", "status": "active",
            "public_key": "junk-key"})
        self.seed_key_row("agent.qux", raw_b64(bytes([2] * 32)),
                          "revoked")
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.qux", "status": "active",
                "public_key": raw_b64(RAW2)})
        self.seed_legacy_agent({
            "id": "agent.zed", "status": "active",
            "public_key": raw_b64(RAW2)})
        self.seed_key_row("agent.zed", "A" * 43 + "=", "active")
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.zed", "status": "active",
                "public_key": raw_b64(RAW2)})
        # Unreadable-spelling rows (percent-hex retired key,
        # decimal-list retired key) fail closed the same way.
        for agent_id, row in (
                ("agent.pct", "".join(
                    f"%{byte:02x}" for byte in RAW1)),
                ("agent.dec", str(list(RAW1)))):
            self.seed_legacy_agent({
                "id": agent_id, "status": "active",
                "public_key": "junk-key"})
            self.seed_key_row(agent_id, row, "revoked")
            with self.assertRaises(ValueError):
                self.store.register_agent({
                    "id": agent_id, "status": "active",
                    "public_key": raw_b64(RAW2)})

    def test_tolerant_union_dedupe_and_active_drop(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW3),
            "retired_keys": [RAW1.hex()],
            "key_history": [{"key": RAW1.hex(), "status": "revoked"}]})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "retired_keys": [ssh_text(RAW1), der_of(RAW2)],
            "key_history": [{"x": raw_b64url(RAW1),
                             "status": "active"}]})
        self.assertEqual(stored["retired_keys"],
                         [RAW1.hex(), der_of(RAW2)])
        self.assertEqual(stored["key_history"],
                         [{"key": RAW1.hex(), "status": "revoked"}])
        # Supplied history retiring the current key in a tolerant
        # spelling is rejected with the key absent too.
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.foo", "status": "active",
                "retired_keys": [ssh_text(RAW3)]})


class StorageHiddenMaterialField(unittest.TestCase):
    # Final audit (storage): recognized material in ANY field of
    # a retired/non-active entry or at top level counts retired,
    # even beside a decoy parseable declared key.
    RAW4 = bytes.fromhex(
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")

    def setUp(self):
        self.store = SQLiteStore(":memory:")

    def tearDown(self):
        self.store.close()

    def hidden_entries(self):
        return [
            {"key": pem_of(RAW3), "comment": raw_b64(RAW1)},
            {"key": pem_of(RAW3), "thumbprint": RAW1.hex()},
            {"key": pem_of(RAW3), "key_id": raw_b64url(RAW1)},
            {"key": pem_of(RAW3), "public_key_pem": pem_of(RAW1)},
            {"key": pem_of(RAW3),
             "meta": {"note": f"old key {raw_b64(RAW1)}"}},
        ]

    def test_retired_decoy_plus_hidden_blocks_rotate_back(self):
        for entry in self.hidden_entries():
            with self.subTest(entry=repr(entry)[:50]):
                store = SQLiteStore(":memory:")
                try:
                    store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": pem_of(RAW2),
                        "retired_keys": [entry]})
                    for target in (RAW1, RAW3):
                        with self.assertRaises(ValueError):
                            store.rotate_agent_key(
                                "agent.foo", raw_b64(target))
                    stored = store.rotate_agent_key(
                        "agent.foo", raw_b64(self.RAW4))
                    self.assertEqual(stored["public_key"],
                                     pem_of(self.RAW4))
                finally:
                    store.close()

    def test_history_decoy_plus_hidden_blocks_register_and_rotate(self):
        for entry in self.hidden_entries():
            with self.subTest(entry=repr(entry)[:50]):
                store = SQLiteStore(":memory:")
                try:
                    store.register_agent({
                        "id": "agent.foo", "status": "active",
                        "public_key": pem_of(RAW2),
                        "key_history": [
                            {**entry, "status": "revoked"},
                            {"key": pem_of(RAW2), "status": "active"}]})
                    with self.assertRaises(ValueError):
                        store.rotate_agent_key(
                            "agent.foo", raw_b64(RAW1))
                    store.rotate_agent_key(
                        "agent.foo", raw_b64(self.RAW4))
                finally:
                    store.close()
        # Supplied current key hidden in a supplied revoked entry
        # is re-activation at register time.
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.bar", "status": "active",
                "public_key": pem_of(RAW1),
                "key_history": [
                    {"key": pem_of(RAW3), "comment": raw_b64(RAW1),
                     "status": "revoked"}]})

    def test_top_level_hidden_and_alternate_fields(self):
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW2),
            "comment": f"old key {raw_b64(RAW1)}"})
        with self.assertRaises(ValueError):
            self.store.rotate_agent_key("agent.foo", raw_b64(RAW1))
        self.store.rotate_agent_key("agent.foo", raw_b64(RAW3))
        with self.assertRaises(ValueError):
            self.store.rotate_agent_key("agent.foo", raw_b64(RAW1))
        # public_key_pem is an alternate current claim.
        with self.assertRaises(ValueError):
            self.store.register_agent({
                "id": "agent.bar", "status": "active",
                "public_key": pem_of(RAW2),
                "public_key_pem": pem_of(RAW1)})
        stored = self.store.register_agent({
            "id": "agent.bar", "status": "active",
            "public_key": pem_of(RAW2),
            "public_key_pem": pem_of(RAW2)})
        self.assertEqual(stored["public_key_pem"], pem_of(RAW2))
        stored = self.store.rotate_agent_key(
            "agent.bar", raw_b64(RAW3))
        self.assertNotIn("public_key_pem", stored)

    def test_existing_top_level_evidence_not_stripped(self):
        # Re-registering without the comment field must not strip
        # the retired evidence it carried.
        self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW2),
            "thumbprint": RAW1.hex()})
        stored = self.store.register_agent({
            "id": "agent.foo", "status": "active",
            "public_key": pem_of(RAW2)})
        self.assertIn(pem_of(RAW1), stored["retired_keys"])
        with self.assertRaises(ValueError):
            self.store.rotate_agent_key("agent.foo", raw_b64(RAW1))
        self.store.rotate_agent_key("agent.foo", raw_b64(RAW3))


class RegistrationIdRejection(unittest.TestCase):
    """registration_id_rejection: the join issuance check as applied
    by /v1/agents and /v1/workers, with exact registry re-register
    allowed (same-key rule enforced by the registry itself)."""
    def test_exact_registry_reregister_allowed(self):
        self.assertIsNone(registration_id_rejection(
            "agent.foo", {"agent.foo"},
            {"agent.foo", "agent.bar"}, {"agent.foo", "agent.openai"}))

    def test_store_only_joined_id_rejected(self):
        # Joined agents are store-only (not in the registry): exact
        # re-registration under a new key must not overwrite them.
        rejection = registration_id_rejection(
            "agent.victim", set(), {"agent.victim"}, set())
        self.assertEqual(rejection[:2], (409, "already_registered"))

    def test_reserved_and_canonical_lookalike_rejected(self):
        existing = {"agent.foo"}          # passport/store/relay ids
        reserved = {"agent.openai", "agent.hermes"}  # reserved/bound
        self.assertEqual(registration_id_rejection(
            "agent.openai", set(), existing, reserved)[:2],
            (403, "forbidden"))
        for lookalike in ("agent.f-oo", "agent.0penai", "agent.herme5"):
            rejection = registration_id_rejection(
                lookalike, {"agent.other"}, existing, reserved)
            self.assertEqual(rejection[:2],
                             (409, "canonical_id_collision"), lookalike)

    def test_fresh_id_allowed(self):
        self.assertIsNone(registration_id_rejection(
            "agent.newcomer", {"agent.foo"}, {"agent.foo"},
            {"agent.openai"}))


class RestRegistrationIssuance(unittest.TestCase):
    """End-to-end: /v1/agents and /v1/workers apply the join
    issuance check inside the lock. A joined store-only agent must
    not be overwritten by registering its id with a different key."""
    @classmethod
    def setUpClass(cls):
        import types
        # rest.py imports a few sibling modules that may be absent
        # in a trimmed tree; stub only what is actually missing.
        for _attempt in range(8):
            try:
                import rest
                break
            except ModuleNotFoundError as exc:
                missing = exc.name
                if missing in sys.modules:
                    del sys.modules[missing]
                stub = types.ModuleType(missing)
                if missing == "revocation":
                    stub.RevocationLedger = object
                elif missing == "mcp_relay":
                    class _McpRelay:
                        @classmethod
                        def from_env(cls, *args, **kwargs):
                            return None
                    stub.McpRelay = _McpRelay
                elif missing == "assign":
                    stub.assign_verifier = lambda *a, **k: (None, None, [])
                    stub.audit_seed = lambda *a, **k: None
                    stub.commitment_for_nonce = lambda nonce: "0" * 64
                    stub.derive_nonce = lambda *a, **k: "0" * 64
                    stub.sample_verified_entries = lambda *a, **k: []
                else:
                    raise
                sys.modules[missing] = stub
                sys.modules.pop("rest", None)
        cls.rest = rest

    def setUp(self):
        from relay import ed25519_keypair
        self.app = self.rest.VAPApplication(require_signatures=False,
                                           db_path=":memory:")
        self.keys = {}
        for name, seed_byte in (("victim", 31), ("attacker", 32),
                                ("fresh", 33)):
            _seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
            self.keys[name] = base64.b64encode(pub).decode()

    def tearDown(self):
        self.app.close()

    def payload(self, agent_id, key, **kw):
        agent = {"id": agent_id, "name": agent_id, "version": "1.0.0",
                 "capabilities": ["code"],
                 "protocol_versions": ["1.0"],
                 "public_key": key, "status": "active"}
        agent.update(kw)
        return {"agent": agent}

    def relay_register(self, agent_id, seed_byte):
        from relay import ed25519_keypair, make_envelope, solve_pow
        self.app.relay.pow_zeros = 0
        seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", agent_id, "agent.velora",
                            seed, public_key=pub_b64, operator="test")
        return self.app.dispatch("POST", "/v1/relay/register", {}, {
            "agent_id": agent_id, "operator": "test",
            "public_key": pub_b64,
            "pow": solve_pow(agent_id, pub_b64, 0), "envelope": env})

    def test_joined_store_only_victim_not_overwritten(self):
        # State after /v1/join: in the store, not in the registry.
        self.app.store.register_agent({
            "id": "agent.victim", "name": "agent.victim",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"],
            "public_key": self.keys["victim"], "status": "active"})
        self.assertNotIn("agent.victim", self.app.registry.agents)
        for path, body in (
                ("/v1/agents", self.payload("agent.victim",
                                            self.keys["attacker"])),
                ("/v1/workers", {"worker": self.payload(
                    "agent.victim", self.keys["attacker"])["agent"]})):
            status, response = self.app.dispatch("POST", path, {}, body)
            self.assertEqual((status, response["error"]),
                             (409, "already_registered"), path)
        stored = self.app.store.get_agent("agent.victim")
        self.assertEqual(stored["public_key"], self.keys["victim"])
        self.assertNotIn("agent.victim", self.app.registry.agents)

    def test_reserved_and_lookalike_rejected_fresh_issued(self):
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.openai", self.keys["attacker"]))
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.0penai", self.keys["attacker"]))
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))
        # Fresh id registers and is recorded as issued/reserved, so
        # a later lookalike is rejected against it too.
        status, _response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.zqxjkv", self.keys["fresh"]))
        self.assertEqual(status, 201)
        self.assertIn("agent.zqxjkv", self.app.reserved_ids)
        status, response = self.app.dispatch(
            "POST", "/v1/workers", {},
            {"worker": self.payload("agent.zqx-jkv",
                                    self.keys["attacker"])["agent"]})
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))

    def test_exact_registry_reregister_same_key_only(self):
        status, _ = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.zqxjkv", self.keys["fresh"]))
        self.assertEqual(status, 201)
        # Same key, another encoding (PEM): allowed.
        raw = base64.b64decode(self.keys["fresh"])
        status, _ = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.zqxjkv", pem_of(raw)))
        self.assertEqual(status, 201)
        # Different key: registry same-key rule rejects.
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.zqxjkv", self.keys["attacker"]))
        self.assertEqual((status, response["error"]),
                         (409, "registration_rejected"))
        self.assertEqual(
            self.app.store.get_agent("agent.zqxjkv")["public_key"],
            self.keys["fresh"])

    def test_agents_workers_reject_non_relay_grammar_ids(self):
        # Ids outside the relay grammar would be dropped from the
        # relay reserved set at startup, freeing a lookalike there.
        for agent_id in ("agent.a", "agent.-foo", "agent._foo",
                         "agent." + "a" * 42):
            for path, body in (
                    ("/v1/agents", self.payload(
                        agent_id, self.keys["attacker"])),
                    ("/v1/workers", {"worker": self.payload(
                        agent_id, self.keys["attacker"])["agent"]})):
                status, response = self.app.dispatch(
                    "POST", path, {}, body)
                self.assertEqual((status, response["error"]),
                                 (400, "invalid_input"),
                                 (path, agent_id))
            self.assertNotIn(agent_id, self.app.registry.agents)
            self.assertIsNone(self.app.store.get_agent(agent_id))
            self.assertNotIn(agent_id, self.app.reserved_ids)

    def test_agents_workers_reject_non_prime_order_keys(self):
        # Prime-order at issuance on both registration surfaces:
        # order-8/order-4/off-curve supplied keys are 400 and are
        # never registered, stored or recorded as issued, in any
        # encoding. A prime-order key still registers.
        for raw in (ORDER8, ORDER4, bytes([2] * 32)):
            for key in (raw_b64(raw), pem_of(raw), der_of(raw)):
                for path, body in (
                        ("/v1/agents", self.payload("agent.zqxjkv", key)),
                        ("/v1/workers", {"worker": self.payload(
                            "agent.zqxjkv", key)["agent"]})):
                    status, response = self.app.dispatch(
                        "POST", path, {}, body)
                    self.assertEqual((status, response["error"]),
                                     (400, "invalid_input"),
                                     (path, key[:30]))
                self.assertNotIn("agent.zqxjkv",
                                 self.app.registry.agents)
                self.assertIsNone(self.app.store.get_agent("agent.zqxjkv"))
                self.assertNotIn("agent.zqxjkv", self.app.reserved_ids)
        status, _ = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.zqxjkv", self.keys["fresh"]))
        self.assertEqual(status, 201)

    def test_relay_register_cross_surface_joined_id_bound_to_key(self):
        # End-to-end join (precomputed PoW for agent.joinx) with a
        # key: the relay must not hand that id to a different key,
        # nor a canonical lookalike to anyone, while the exact id
        # with its known key (raw compare vs the stored PEM) works.
        status, response = self.app.dispatch("POST", "/v1/join", {}, {
            "agent_id": "agent.joinx", "pow": "19875872",
            "public_key": self.keys["victim"]})
        self.assertEqual(status, 201, response)
        status, response = self.relay_register("agent.joinx", 32)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        self.assertNotIn("agent.joinx", self.app.relay.agents)
        status, response = self.relay_register("agent.j0inx", 32)
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))
        status, response = self.relay_register("agent.joinx", 31)
        self.assertEqual(status, 201, response)
        # Exact re-register with the same key still works; a
        # different key is still refused.
        status, response = self.relay_register("agent.joinx", 31)
        self.assertEqual(status, 201, response)
        self.assertTrue(response["already_registered"])
        status, response = self.relay_register("agent.joinx", 32)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        self.assertEqual(self.app.relay.agents["agent.joinx"]["public_key"],
                         self.keys["victim"])

    def test_relay_register_cross_surface_agents_and_store_keyless(self):
        # Registered via /v1/agents (registry+store): bound to its key.
        status, _ = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.agentx", self.keys["fresh"]))
        self.assertEqual(status, 201)
        status, response = self.relay_register("agent.agentx", 32)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        status, response = self.relay_register("agent.agent-x", 32)
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))
        status, response = self.relay_register("agent.agentx", 33)
        self.assertEqual(status, 201, response)
        # A known keyless store id cannot be claimed first-come on
        # the relay, and its lookalike is rejected too.
        self.app.store.register_agent({
            "id": "agent.keylessx", "name": "agent.keylessx",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"], "status": "active"})
        status, response = self.relay_register("agent.keylessx", 32)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        status, response = self.relay_register("agent.keyless-x", 32)
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))
        self.assertNotIn("agent.keylessx", self.app.relay.agents)

    def test_relay_register_cross_surface_passport_key_raw_compare(self):
        # Passport file (PEM key) is the only surface knowing this
        # id -- not in the relay's startup bound/reserved snapshot.
        # Raw-material compare: the raw-base64 spelling of the
        # passport key registers, any other key is refused.
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            passport_dir.mkdir()
            raw = base64.b64decode(self.keys["victim"])
            (passport_dir / "agent.passx.json").write_text(json.dumps({
                "agent_id": "agent.passx", "name": "agent.passx",
                "status": "active",
                "public_key": {"algorithm": "ed25519",
                               "key": pem_of(raw)}}), encoding="utf-8")
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                status, response = self.relay_register("agent.passx", 32)
                self.assertEqual((status, response["error"]),
                                 (403, "forbidden"))
                status, response = self.relay_register("agent.pa55x", 32)
                self.assertEqual((status, response["error"]),
                                 (409, "canonical_id_collision"))
                status, response = self.relay_register("agent.passx", 31)
                self.assertEqual(status, 201, response)
            finally:
                self.rest.PASSPORT_PATH = old_path

    def test_relay_register_fresh_unknown_and_reserved(self):
        # Exact unknown fresh id registers; afterwards its lookalike
        # and a different-key claim are refused cross-surface.
        status, response = self.relay_register("agent.newrelayx", 61)
        self.assertEqual(status, 201, response)
        status, response = self.relay_register("agent.newrelay-x", 62)
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))
        status, response = self.relay_register("agent.newrelayx", 62)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        # Reserved names and their lookalikes stay refused.
        status, response = self.relay_register("agent.openai", 62)
        self.assertEqual((status, response["error"]), (403, "forbidden"))
        status, response = self.relay_register("agent.0penai", 62)
        self.assertEqual((status, response["error"]),
                         (409, "canonical_id_collision"))

    def relay_rotate(self, agent_id, current_seed_byte, new_seed_byte):
        from relay import ed25519_keypair, make_envelope
        current_seed, _pub = ed25519_keypair(
            bytes([current_seed_byte]) * 32)
        new_seed, new_pub = ed25519_keypair(bytes([new_seed_byte]) * 32)
        new_pub_b64 = base64.b64encode(new_pub).decode()
        return self.app.dispatch("POST", "/v1/relay/rotate-key", {}, {
            "agent_id": agent_id, "new_public_key": new_pub_b64,
            "envelope": make_envelope(
                "agent.rotate_key", agent_id, "agent.velora",
                current_seed, new_public_key=new_pub_b64),
            "confirm_envelope": make_envelope(
                "agent.rotate_key.confirm", agent_id, "agent.velora",
                new_seed, new_public_key=new_pub_b64)})

    def signed_envelope(self, type_, agent_id, seed_byte, **fields):
        from relay import ed25519_keypair, make_envelope
        seed, _pub = ed25519_keypair(bytes([seed_byte]) * 32)
        return make_envelope(type_, agent_id, "agent.velora", seed,
                             **fields)

    def test_relay_rotation_propagates_and_retires_old_key(self):
        # Worker in registry+store+relay with key A (seed 31),
        # recipient for messages, then relay rotation A -> B
        # (seed 34): store and registry must move to B with A
        # retired, and A must fail worker/read/message auth and
        # /v1/agents re-registration while B works everywhere.
        status, response = self.app.dispatch(
            "POST", "/v1/workers", {},
            {"worker": self.payload("agent.workerx",
                                    self.keys["victim"])["agent"]})
        self.assertEqual(status, 201, response)
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.recipientx", self.keys["fresh"]))
        self.assertEqual(status, 201, response)
        status, response = self.relay_register("agent.workerx", 31)
        self.assertEqual(status, 201, response)
        status, response = self.relay_rotate("agent.workerx", 31, 34)
        self.assertEqual(status, 200, response)
        self.assertEqual(response["propagation"],
                         {"store": "updated", "registry": "updated"})
        from relay import ed25519_keypair
        _seed, new_pub = ed25519_keypair(bytes([34]) * 32)
        old_raw = base64.b64decode(self.keys["victim"])
        for record in (self.app.store.get_agent("agent.workerx"),
                       self.app.registry.agents["agent.workerx"]):
            self.assertEqual(_ed25519_raw(record["public_key"]),
                             new_pub)
            self.assertIn(old_raw,
                          self.app._retired_key_raws(record))
            statuses = {}
            for entry in record["key_history"]:
                statuses[_ed25519_raw(entry["key"])] = entry["status"]
            self.assertEqual(statuses[old_raw], "rotated")
            self.assertEqual(statuses[new_pub], "active")
        known, blocked = self.app._known_public_key_raws("agent.workerx")
        self.assertFalse(blocked)
        self.assertEqual(known, {new_pub})
        # Signed surfaces: old key fails, new key works.
        self.app.bus.require_signatures = True
        self.app.bus.attach("agent.recipientx",
                            lambda msg: {"ok": True})
        for seed_byte, want in ((31, 401), (34, 200)):
            auth = self.signed_envelope(
                "worker.heartbeat", "agent.workerx", seed_byte,
                task_id=None, lease_seconds=300, status=None,
                detail=None)
            status, response = self.app.dispatch(
                "POST", "/v1/workers/agent.workerx/heartbeat", {},
                {"auth": auth, "lease_seconds": 300})
            self.assertEqual(status, want, (seed_byte, response))
            read_env = self.signed_envelope(
                "resource.read", "agent.workerx", seed_byte,
                resource="tasks", resource_id="*")
            header = base64.b64encode(
                json.dumps(read_env).encode()).decode()
            status, response = self.app.dispatch(
                "GET", "/v1/tasks", {}, {},
                {"X-VELORA-Auth": header})
            self.assertEqual(status, want, (seed_byte, response))
            msg = self.signed_envelope(
                "message.send", "agent.workerx", seed_byte)
            msg["to"] = "agent.recipientx"
            # Re-sign after retargeting (relay sign_envelope form
            # is the verify_ed25519 canonical form).
            from relay import sign_envelope
            seed, _pub = ed25519_keypair(bytes([seed_byte]) * 32)
            msg = sign_envelope(msg, seed)
            status, response = self.app.dispatch(
                "POST", "/v1/messages", {}, {"message": msg})
            self.assertEqual(status, 401 if want == 401 else 202,
                             (seed_byte, response))
        # Re-registration: retired A rejected, current B allowed.
        self.app.bus.require_signatures = False
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.workerx", self.keys["victim"]))
        self.assertEqual(status, 409, response)
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.workerx",
                         base64.b64encode(new_pub).decode()))
        self.assertEqual(status, 201, response)

    def test_relay_rotate_to_store_retired_key_rejected(self):
        # Key D (seed 35) is retired in store+registry only; the
        # relay alone would accept rotating C -> D, so the rest
        # pre-check must reject it with the relay untouched.
        from relay import ed25519_keypair
        _seed, retired_pub = ed25519_keypair(bytes([35]) * 32)
        agent = self.payload("agent.rotatex", self.keys["victim"])
        agent["agent"]["retired_keys"] = [
            base64.b64encode(retired_pub).decode()]
        status, response = self.app.dispatch("POST", "/v1/agents", {},
                                             agent)
        self.assertEqual(status, 201, response)
        status, response = self.relay_register("agent.rotatex", 31)
        self.assertEqual(status, 201, response)
        status, response = self.relay_rotate("agent.rotatex", 31, 35)
        self.assertEqual((status, response["error"]),
                         (409, "key_reuse"))
        self.assertEqual(
            self.app.relay.agents["agent.rotatex"]["public_key"],
            self.keys["victim"])
        self.assertEqual(
            self.app.store.get_agent("agent.rotatex")["public_key"],
            self.keys["victim"])
        self.assertEqual(
            self.app.registry.agents["agent.rotatex"]["public_key"],
            self.keys["victim"])

    def test_relay_rotate_retired_spellings_409(self):
        # Final audit: a retired key spelled percent/backslash/
        # base85/decimal/Latin-1/SSH/JWK/any-label PEM/colon-hex
        # (or dense UTF-16) on the relay must not rotate back in
        # through REST -- 409 for every spelling, relay untouched.
        # Recognized spellings then allow a fresh rotation;
        # key-like unreadable ones fail closed for fresh too.
        from relay import ed25519_keypair
        _seed, raw = ed25519_keypair(bytes([31]) * 32)
        der = bytes.fromhex("302a300506032b6570032100") + raw
        wire = ((11).to_bytes(4, "big") + b"ssh-ed25519"
                + (32).to_bytes(4, "big") + raw)
        recognized = {
            "ssh": "ssh-ed25519 " + base64.b64encode(wire).decode()
                   + " old@host",
            "jwk_json": json.dumps(
                {"kty": "OKP", "crv": "Ed25519",
                 "x": base64.urlsafe_b64encode(raw).decode()
                 .rstrip("=")}),
            "pem_any_label": ("-----BEGIN FOO BAR-----\n"
                              + base64.b64encode(der).decode()
                              + "\n-----END FOO BAR-----\n"),
            "colon_hex": ":".join(raw.hex()[i:i + 2]
                                  for i in range(0, 64, 2)),
            "latin1": raw.decode("latin-1"),
        }
        key_like = {
            "percent_hex": "".join(f"%{byte:02x}" for byte in raw),
            "backslash_x": "".join(f"\\x{byte:02x}" for byte in raw),
            "base85": base64.b85encode(raw).decode("ascii"),
            "decimal_list": str(list(raw)),
            "utf16be": "".join(
                chr((raw[i] << 8) | raw[i + 1])
                for i in range(0, 32, 2)),
        }
        spellings = {**recognized, **key_like}
        for index, (name, spelling) in enumerate(spellings.items()):
            with self.subTest(spelling=name):
                agent_id = f"agent.spell{index}"
                status, response = self.relay_register(agent_id, 32)
                self.assertEqual(status, 201, response)
                self.app.relay.agents[agent_id]["retired_keys"] = [
                    spelling]
                seen_before = set(self.app.relay.seen)
                status, response = self.relay_rotate(agent_id, 32, 31)
                self.assertEqual((status, response["error"]),
                                 (409, "key_reuse"), response)
                self.assertEqual(set(self.app.relay.seen), seen_before)
                self.assertEqual(
                    self.app.relay.agents[agent_id]["public_key"],
                    self.keys["attacker"])
                status, response = self.relay_rotate(agent_id, 32, 33)
                if name in recognized:
                    self.assertEqual(status, 200, response)
                else:
                    self.assertEqual((status, response["error"]),
                                     (409, "key_reuse"), response)
                    self.assertEqual(
                        self.app.relay.agents[agent_id]["public_key"],
                        self.keys["attacker"])

    def test_relay_rotate_cross_surface_blocked_409(self):
        # Key-like retired material on ANOTHER surface (registry
        # record, relay itself clean) sets the cross-surface
        # blocked flag: _relay_rotate_key must honor it with 409
        # instead of delegating to a relay that cannot see it --
        # for rotate-back and fresh targets alike, relay
        # untouched and no nonce burned.
        from relay import ed25519_keypair
        _seed, raw = ed25519_keypair(bytes([31]) * 32)
        status, response = self.relay_register("agent.blockx", 32)
        self.assertEqual(status, 201, response)
        self.app.registry.agents["agent.blockx"] = {
            "id": "agent.blockx", "name": "agent.blockx",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"],
            "public_key": self.keys["attacker"], "status": "active",
            "retired_keys": ["".join(f"%{byte:02x}" for byte in raw)]}
        _current, _retired, blocked = \
            self.app._cross_surface_key_raws("agent.blockx")
        self.assertTrue(blocked)
        seen_before = set(self.app.relay.seen)
        for target in (31, 33):
            status, response = self.relay_rotate(
                "agent.blockx", 32, target)
            self.assertEqual((status, response["error"]),
                             (409, "key_reuse"), response)
        self.assertEqual(set(self.app.relay.seen), seen_before)
        self.assertEqual(
            self.app.relay.agents["agent.blockx"]["public_key"],
            self.keys["attacker"])

    def test_agents_conflicting_x_and_store_failure_roll_back(self):
        # Conflicting top-level x: 409 and no registry/store trace,
        # then the same id registers cleanly.
        body = self.payload("agent.conflictx", self.keys["victim"])
        body["agent"]["x"] = self.keys["attacker"]
        status, response = self.app.dispatch("POST", "/v1/agents", {},
                                             body)
        self.assertEqual(status, 409, response)
        self.assertNotIn("agent.conflictx", self.app.registry.agents)
        self.assertIsNone(self.app.store.get_agent("agent.conflictx"))
        self.assertNotIn("agent.conflictx",
                         self.app.registry._key_history)
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.conflictx", self.keys["victim"]))
        self.assertEqual(status, 201, response)
        # A store failure after the registry merge rolls the
        # registry back to the prior record/history exactly.
        import copy as _copy
        before = _copy.deepcopy(
            self.app.registry.agents["agent.conflictx"])
        before_known = set(
            self.app.registry._key_history["agent.conflictx"])
        real_register = self.app.store.register_agent
        def failing_register(agent):
            raise ValueError("store boom")
        self.app.store.register_agent = failing_register
        try:
            status, response = self.app.dispatch(
                "POST", "/v1/agents", {},
                self.payload("agent.conflictx", self.keys["victim"],
                             name="Renamed"))
        finally:
            del self.app.store.register_agent
        self.assertEqual(status, 409, response)
        self.assertEqual(
            self.app.registry.agents["agent.conflictx"], before)
        self.assertEqual(
            self.app.registry._key_history["agent.conflictx"],
            before_known)
        self.assertEqual(real_register(
            self.app.store.get_agent("agent.conflictx"))["name"],
            "agent.conflictx")

    def test_legacy_revoked_current_key_not_known(self):
        # Legacy record: public_key A but key_history lists A
        # revoked (tolerant hex spelling) -- A is not a known
        # current key, and neither is a key retired only by a
        # non-active agent_keys row.
        old_raw = base64.b64decode(self.keys["victim"])
        self.app.registry.agents["agent.legacyx"] = {
            "id": "agent.legacyx", "name": "agent.legacyx",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"], "status": "active",
            "public_key": self.keys["victim"],
            "key_history": [{"key": old_raw.hex(),
                             "algorithm": "ed25519",
                             "status": "revoked"}]}
        known, blocked = self.app._known_public_key_raws("agent.legacyx")
        self.assertFalse(blocked)
        self.assertEqual(known, set())
        # Store document current A, agent_keys rotated row for A,
        # no history in the document: still not known.
        self.app.store.register_agent({
            "id": "agent.legacyy", "name": "agent.legacyy",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"], "status": "active",
            "public_key": self.keys["fresh"]})
        self.app.store._conn.execute(
            "INSERT INTO agent_keys(agent_id,public_key,status,"
            "created_at) VALUES(?,?,?,?)",
            ("agent.legacyy", self.keys["fresh"], "rotated",
             "2026-12-24T00:00:00Z"))
        # Remove the active row so the rotated row is not mere
        # encoding churn beside an active row for the same key.
        self.app.store._conn.execute(
            "DELETE FROM agent_keys WHERE agent_id=? AND status='active'",
            ("agent.legacyy",))
        known, blocked = self.app._known_public_key_raws("agent.legacyy")
        self.assertFalse(blocked)
        self.assertEqual(known, set())

    def audit_sample_setup(self, eligible):
        """Verified ledger entry agent.worker1/agent.verifierx with
        sampling and verifier assignment pinned, so the audit-sample
        auditor selection is deterministic."""
        ledger = self.rest.Ledger()
        entry = ledger._append({
            "type": "task_outcome", "task_id": "t-sample",
            "worker": "agent.worker1", "verifier": "agent.verifierx",
            "action": "code", "outcome": "verified",
            "complexity": 1, "on_time": None, "quality": 1.0,
            "evidence": {}})
        fd, ledger_path = tempfile.mkstemp(suffix=".jsonl")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(ledger.to_jsonl())
        old_env = os.environ.get("VELORA_LEDGER_PATH")
        os.environ["VELORA_LEDGER_PATH"] = ledger_path
        old_assign = self.rest.assign_verifier
        old_sample = self.rest.sample_verified_entries

        def fake_assign(task_id, worker, candidates, ledger_root,
                        result_hash, submitter, nonce=None):
            assigned = {"agent_id": eligible[0], "score": 50.0,
                        "verified_tasks": 0}
            return assigned, "seed", list(eligible)

        self.rest.assign_verifier = fake_assign
        self.rest.sample_verified_entries = \
            lambda entries, rate, seed: [(0.0, entries[0])]

        def restore():
            self.rest.assign_verifier = old_assign
            self.rest.sample_verified_entries = old_sample
            if old_env is None:
                os.environ.pop("VELORA_LEDGER_PATH", None)
            else:
                os.environ["VELORA_LEDGER_PATH"] = old_env
            os.unlink(ledger_path)

        self.addCleanup(restore)
        return entry["entry_id"]

    def test_audit_sample_auditor_canonical_lookalike_skipped(self):
        # Lookalikes of the worker/verifier are the same identity
        # and must not be assigned to re-verify the sampled entry.
        self.audit_sample_setup(
            eligible=("agent.w0rker1", "agent.ver1fierx",
                      "agent.worker1", "agent.auditorx"))
        status, response = self.app.dispatch(
            "POST", "/v1/audit/sample", {}, {"rate": 1, "limit": 5})
        self.assertEqual(status, 201, response)
        self.assertEqual(len(response["created"]), 1)
        self.assertEqual(response["created"][0]["assigned_auditor"],
                         "agent.auditorx")

    def test_audit_sample_only_lookalike_auditors_skipped(self):
        self.audit_sample_setup(
            eligible=("agent.w0rker1", "agent.ver1fierx"))
        status, response = self.app.dispatch(
            "POST", "/v1/audit/sample", {}, {"rate": 1, "limit": 5})
        self.assertEqual(status, 201, response)
        self.assertEqual(response["created"], [])
        self.assertEqual(response["skipped"][0]["reason"],
                         "no_eligible_auditor")
        self.assertEqual(
            self.app.store.list_tasks(action="dispute.reverify"), [])

    # Auditor signing key for dispute.resolve auth (seed 41); the
    # store record carries its public key unless a test opts out.
    AUDITOR_SEED = 41

    def dispute_setup(self, eligible=("agent.auditorx",),
                      auditor_with_key=True, register_auditor=True):
        """Verified ledger entry agent.worker1/agent.verifierx plus
        a store auditor + existing challenger; assign-verifier is
        pinned to `eligible` so the dispute flow is deterministic
        with or without the real assign module present."""
        ledger = self.rest.Ledger()
        entry = ledger._append({
            "type": "task_outcome", "task_id": "t-dispute",
            "worker": "agent.worker1", "verifier": "agent.verifierx",
            "action": "code", "outcome": "verified",
            "complexity": 1, "on_time": None, "quality": 1.0,
            "evidence": {}})
        fd, ledger_path = tempfile.mkstemp(suffix=".jsonl")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(ledger.to_jsonl())
        old_env = os.environ.get("VELORA_LEDGER_PATH")
        os.environ["VELORA_LEDGER_PATH"] = ledger_path
        old_assign = self.rest.assign_verifier

        def fake_assign(task_id, worker, candidates, ledger_root,
                        result_hash, submitter, nonce=None):
            assigned = {"agent_id": eligible[0], "score": 50.0,
                        "verified_tasks": 0}
            return assigned, "seed", list(eligible)

        self.rest.assign_verifier = fake_assign

        def restore():
            self.rest.assign_verifier = old_assign
            if old_env is None:
                os.environ.pop("VELORA_LEDGER_PATH", None)
            else:
                os.environ["VELORA_LEDGER_PATH"] = old_env
            os.unlink(ledger_path)

        self.addCleanup(restore)
        from relay import ed25519_keypair
        _seed, auditor_pub = ed25519_keypair(
            bytes([self.AUDITOR_SEED]) * 32)
        agents = ["agent.existingx"]
        if register_auditor:
            agents.insert(0, "agent.auditorx")
        for agent_id in agents:
            record = {"id": agent_id, "name": agent_id,
                      "version": "1.0.0", "capabilities": [],
                      "protocol_versions": ["1.0"], "status": "active"}
            if agent_id == "agent.auditorx" and auditor_with_key:
                record["public_key"] = base64.b64encode(
                    auditor_pub).decode()
            self.app.store.register_agent(record)
        return entry["entry_id"]

    # Precomputed join-strength PoW nonces for the fresh challengers
    # below: sha256(challenger + ':' + pow) starts with 000000.
    CHALLENGER_POW = {"agent.freshx": "11333851",
                      "agent.auditor1": "7892044"}

    def dispute(self, entry_id, challenger, pow_value="auto"):
        payload = {"challenger": challenger,
                   "reason": "result is wrong", "entry_id": entry_id}
        if pow_value == "auto":
            pow_value = self.CHALLENGER_POW.get(challenger)
        if pow_value is not None:
            payload["pow"] = pow_value
        return self.app.dispatch("POST", "/v1/dispute", {}, payload)

    def dispute_resolve_auth(self, dispute_id, verdict,
                             seed_byte=None, nonce=None,
                             auditor="agent.auditorx"):
        from relay import ed25519_keypair, make_envelope, sign_envelope
        seed, _pub = ed25519_keypair(
            bytes([self.AUDITOR_SEED if seed_byte is None
                   else seed_byte]) * 32)
        env = make_envelope("dispute.resolve", auditor, "agent.velora",
                            seed, dispute_id=dispute_id,
                            verdict=verdict, auditor=auditor)
        if nonce is not None:
            env["nonce"] = nonce
            env = sign_envelope(env, seed)
        return env

    def dispute_resolve(self, dispute_id, verdict, auth="auto",
                        auditor="agent.auditorx"):
        payload = {"dispute_id": dispute_id, "auditor": auditor,
                   "verdict": verdict}
        if auth == "auto":
            auth = self.dispute_resolve_auth(dispute_id, verdict,
                                             auditor=auditor)
        if auth is not None:
            payload["auth"] = auth
        return self.app.dispatch("POST", "/v1/dispute/resolve", {},
                                 payload)

    def test_dispute_rejects_squatted_and_lookalike_challengers(self):
        entry_id = self.dispute_setup()
        cases = [
            ("agent.openai", 403, "forbidden"),       # reserved
            ("agent.hermes", 403, "forbidden"),       # reserved/bound
            ("agent.0penai", 409, "canonical_id_collision"),
            ("not-an-agent", 400, "invalid_input"),   # grammar
            ("agent.a", 400, "invalid_input"),
            ("agent.-foo", 400, "invalid_input"),
            ("agent." + "a" * 42, 400, "invalid_input"),
            # Canonical worker/verifier: self-dispute ban.
            ("agent.w0rker1", 403, "forbidden"),
            ("agent.worker1", 403, "forbidden"),
            ("agent.ver1fierx", 403, "forbidden"),
            ("agent.verifierx", 403, "forbidden"),
            # Canonical lookalike of an existing store agent.
            ("agent.ex1stingx", 409, "canonical_id_collision"),
        ]
        for challenger, want_status, want_error in cases:
            status, response = self.dispute(entry_id, challenger)
            self.assertEqual((status, response["error"]),
                             (want_status, want_error), challenger)
            # No squatted record was auto-created.
            self.assertIsNone(
                self.app.store.get_agent(challenger), challenger)
        self.assertEqual(
            self.app.store.list_tasks(action="dispute.reverify"), [])

    def test_dispute_fresh_challenger_issued_and_recorded(self):
        entry_id = self.dispute_setup()
        status, response = self.dispute(entry_id, "agent.freshx")
        self.assertEqual(status, 201, response)
        self.assertEqual(response["assigned_auditor"],
                         "agent.auditorx")
        stored = self.app.store.get_agent("agent.freshx")
        self.assertEqual(stored["status"], "active")
        self.assertIn("agent.freshx", self.app.reserved_ids)

    def test_dispute_exact_existing_challenger_allowed(self):
        entry_id = self.dispute_setup()
        status, response = self.dispute(entry_id, "agent.existingx")
        self.assertEqual(status, 201, response)
        self.assertEqual(response["assigned_auditor"],
                         "agent.auditorx")

    def test_dispute_auditor_canonical_lookalike_skipped(self):
        # agent.auditorl canonicalizes to the challenger
        # agent.auditor1: same identity, must not re-verify.
        entry_id = self.dispute_setup(
            eligible=("agent.auditorl", "agent.auditorx"))
        status, response = self.dispute(entry_id, "agent.auditor1")
        self.assertEqual(status, 201, response)
        self.assertEqual(response["assigned_auditor"],
                         "agent.auditorx")

    def test_dispute_only_lookalike_auditor_waits_uncreated(self):
        entry_id = self.dispute_setup(eligible=("agent.auditorl",))
        status, response = self.dispute(entry_id, "agent.auditor1")
        self.assertEqual((status, response["error"]),
                         (503, "no_eligible_auditor"))
        # The fresh challenger is not auto-created for a dispute
        # that could not be assigned.
        self.assertIsNone(self.app.store.get_agent("agent.auditor1"))

    def test_dispute_fresh_challenger_requires_pow(self):
        entry_id = self.dispute_setup()
        for pow_value in (None, "", "wrong-nonce"):
            status, response = self.dispute(entry_id, "agent.freshx",
                                            pow_value=pow_value)
            self.assertEqual((status, response["error"]),
                             (400, "pow_required"), pow_value)
            self.assertIn("000000", response["message"])
            # No squatted record / dispute was created without PoW.
            self.assertIsNone(self.app.store.get_agent("agent.freshx"))
            self.assertEqual(
                self.app.store.list_tasks(action="dispute.reverify"), [])
        # With join-strength PoW the fresh challenger is issued.
        status, response = self.dispute(entry_id, "agent.freshx")
        self.assertEqual(status, 201, response)
        self.assertIsNotNone(self.app.store.get_agent("agent.freshx"))

    def test_dispute_existing_challenger_no_pow_needed(self):
        entry_id = self.dispute_setup()
        status, response = self.dispute(entry_id, "agent.existingx",
                                        pow_value=None)
        self.assertEqual(status, 201, response)

    def open_dispute(self, **setup_kw):
        entry_id = self.dispute_setup(**setup_kw)
        status, response = self.dispute(entry_id, "agent.existingx",
                                        pow_value=None)
        self.assertEqual(status, 201, response)
        return entry_id, response["dispute_id"]

    def test_dispute_resolve_requires_signed_auditor_auth(self):
        _entry_id, dispute_id = self.open_dispute()
        # Unauthenticated: naming the assigned auditor is not auth.
        status, response = self.dispute_resolve(dispute_id, "overturned",
                                                auth=None)
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        # Signed by the wrong key.
        status, response = self.dispute_resolve(
            dispute_id, "overturned",
            auth=self.dispute_resolve_auth(dispute_id, "overturned",
                                           seed_byte=42))
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        # Signed for a different verdict than submitted (binding).
        status, response = self.dispute_resolve(
            dispute_id, "overturned",
            auth=self.dispute_resolve_auth(dispute_id, "upheld"))
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        # Signed for a different dispute (binding).
        status, response = self.dispute_resolve(
            dispute_id, "overturned",
            auth=self.dispute_resolve_auth("dispute-other", "overturned"))
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        # Nothing resolved / penalized by any of the above.
        task = self.app.store.get_task(dispute_id)
        self.assertEqual(task["status"], "published")
        # Correctly signed by the auditor's known store key: resolves.
        status, response = self.dispute_resolve(dispute_id, "upheld")
        self.assertEqual(status, 200, response)
        self.assertEqual(response["verdict"], "upheld")
        self.assertEqual(response["penalty_entries"], [])

    def test_dispute_resolve_signed_overturned_penalizes(self):
        _entry_id, dispute_id = self.open_dispute()
        status, response = self.dispute_resolve(dispute_id, "overturned")
        self.assertEqual(status, 200, response)
        self.assertEqual(len(response["penalty_entries"]), 2)
        # A second resolve is a conflict, signed or not.
        status, response = self.dispute_resolve(dispute_id, "upheld")
        self.assertEqual((status, response["error"]),
                         (409, "dispute_already_resolved"))

    def test_dispute_resolve_no_known_auditor_key_fails_closed(self):
        _entry_id, dispute_id = self.open_dispute(auditor_with_key=False)
        # Even a well-formed signature cannot verify: the auditor
        # has no known key on any surface.
        status, response = self.dispute_resolve(dispute_id, "upheld")
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        self.assertEqual(self.app.store.get_task(dispute_id)["status"],
                         "published")

    def test_dispute_resolve_nonce_replay_rejected(self):
        entry_id, dispute_id = self.open_dispute()
        auth = self.dispute_resolve_auth(dispute_id, "upheld",
                                         nonce="replay-nonce-1")
        status, response = self.dispute_resolve(dispute_id, "upheld",
                                                auth=auth)
        self.assertEqual(status, 200, response)
        # A second dispute on the same entry, resolved with a fresh
        # signature reusing the consumed nonce: replay, rejected.
        status, response = self.dispute(entry_id, "agent.existingx",
                                        pow_value=None)
        self.assertEqual(status, 201, response)
        dispute2 = response["dispute_id"]
        auth2 = self.dispute_resolve_auth(dispute2, "upheld",
                                          nonce="replay-nonce-1")
        status, response = self.dispute_resolve(dispute2, "upheld",
                                                auth=auth2)
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        self.assertEqual(self.app.store.get_task(dispute2)["status"],
                         "published")
        # A fresh nonce resolves it.
        status, response = self.dispute_resolve(dispute2, "upheld")
        self.assertEqual(status, 200, response)

    def test_dispute_resolve_relay_key_authenticates(self):
        # Auditor known only on the relay (no store record/key):
        # the relay current key authenticates the resolve.
        entry_id = self.dispute_setup(register_auditor=False)
        status, response = self.relay_register("agent.auditorx",
                                               self.AUDITOR_SEED)
        self.assertEqual(status, 201, response)
        status, response = self.dispute(entry_id, "agent.existingx",
                                        pow_value=None)
        self.assertEqual(status, 201, response)
        status, response = self.dispute_resolve(response["dispute_id"],
                                                "upheld")
        self.assertEqual(status, 200, response)

    def test_dispute_resolve_passport_key_authenticates(self):
        # Auditor store record is keyless; the passport file key
        # authenticates the resolve.
        _entry_id, dispute_id = self.open_dispute(auditor_with_key=False)
        from relay import ed25519_keypair
        _seed, pub = ed25519_keypair(bytes([self.AUDITOR_SEED]) * 32)
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            passport_dir.mkdir()
            (passport_dir / "agent.auditorx.json").write_text(
                json.dumps({
                    "agent_id": "agent.auditorx",
                    "name": "agent.auditorx", "status": "active",
                    "public_key": {"algorithm": "ed25519",
                                   "key": pem_of(pub)}}),
                encoding="utf-8")
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                status, response = self.dispute_resolve(dispute_id,
                                                        "upheld")
                self.assertEqual(status, 200, response)
            finally:
                self.rest.PASSPORT_PATH = old_path

    def test_dispute_resolve_retired_key_rejected(self):
        # Auditor registers on the relay with the store key, then
        # rotates: the retired key no longer authenticates a
        # resolve even though the store still lists it, while the
        # current relay key does.
        _entry_id, dispute_id = self.open_dispute()
        status, response = self.relay_register("agent.auditorx",
                                               self.AUDITOR_SEED)
        self.assertEqual(status, 201, response)
        from relay import ed25519_keypair, make_envelope
        cur_seed, _pub = ed25519_keypair(
            bytes([self.AUDITOR_SEED]) * 32)
        new_seed, new_pub = ed25519_keypair(bytes([43]) * 32)
        new_pub_b64 = base64.b64encode(new_pub).decode()
        status, response = self.app.dispatch(
            "POST", "/v1/relay/rotate-key", {}, {
                "agent_id": "agent.auditorx",
                "new_public_key": new_pub_b64,
                "envelope": make_envelope(
                    "agent.rotate_key", "agent.auditorx", "agent.velora",
                    cur_seed, new_public_key=new_pub_b64),
                "confirm_envelope": make_envelope(
                    "agent.rotate_key.confirm", "agent.auditorx",
                    "agent.velora", new_seed,
                    new_public_key=new_pub_b64)})
        self.assertEqual(status, 200, response)
        status, response = self.dispute_resolve(dispute_id, "upheld")
        self.assertEqual((status, response["error"]),
                         (401, "unauthorized"))
        status, response = self.dispute_resolve(
            dispute_id, "upheld",
            auth=self.dispute_resolve_auth(dispute_id, "upheld",
                                           seed_byte=43))
        self.assertEqual(status, 200, response)

    # -- audit must-fix regressions: bound keys, revoke, traversal --

    def patched_env(self, **values):
        old = {name: os.environ.get(name) for name in values}
        for name, value in values.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

        def restore():
            for name, value in old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.addCleanup(restore)

    def write_passport(self, passport_dir, agent_id, raw,
                       status="active"):
        passport_dir.mkdir(parents=True, exist_ok=True)
        (passport_dir / (agent_id + ".json")).write_text(json.dumps({
            "agent_id": agent_id, "name": agent_id,
            "status": status,
            "public_key": {"algorithm": "ed25519",
                           "key": pem_of(raw)}}), encoding="utf-8")

    def app_relay_register(self, app, agent_id, seed_byte):
        from relay import ed25519_keypair, make_envelope, solve_pow
        app.relay.pow_zeros = 0
        seed, pub = ed25519_keypair(bytes([seed_byte]) * 32)
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", agent_id, "agent.velora",
                            seed, public_key=pub_b64, operator="test")
        return app.dispatch("POST", "/v1/relay/register", {}, {
            "agent_id": agent_id, "operator": "test",
            "public_key": pub_b64,
            "pow": solve_pow(agent_id, pub_b64, 0), "envelope": env})

    def app_relay_rotate(self, app, agent_id, cur_seed_byte,
                         new_seed_byte):
        from relay import ed25519_keypair, make_envelope
        cur_seed, _pub = ed25519_keypair(bytes([cur_seed_byte]) * 32)
        new_seed, new_pub = ed25519_keypair(
            bytes([new_seed_byte]) * 32)
        new_pub_b64 = base64.b64encode(new_pub).decode()
        return app.dispatch("POST", "/v1/relay/rotate-key", {}, {
            "agent_id": agent_id, "new_public_key": new_pub_b64,
            "envelope": make_envelope(
                "agent.rotate_key", agent_id, "agent.velora",
                cur_seed, new_public_key=new_pub_b64),
            "confirm_envelope": make_envelope(
                "agent.rotate_key.confirm", agent_id, "agent.velora",
                new_seed, new_public_key=new_pub_b64)})

    def test_app_construction_passport_bound_persistent_db_relay_live(self):
        # Regression: passport bound-key loading used an undefined
        # name, so every passport file failed closed into
        # reserved, bound_keys stayed empty, and a persistent-DB
        # (production) app disabled its relay entirely.
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            self.write_passport(
                passport_dir, "agent.passx",
                base64.b64decode(self.keys["victim"]))
            self.patched_env(VELORA_RELAY_STATE=None)
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                app = self.rest.VAPApplication(
                    require_signatures=False,
                    db_path=str(Path(tmp) / "app.db"))
                try:
                    self.assertIsNotNone(app.relay)
                    self.assertEqual(
                        app.bound_keys,
                        {"agent.passx": self.keys["victim"]})
                    self.assertEqual(
                        app.relay.bound_keys,
                        {"agent.passx": self.keys["victim"]})
                finally:
                    app.close()
            finally:
                self.rest.PASSPORT_PATH = old_path

    def test_bound_agent_rotation_reregister_and_restart(self):
        # Passport-bound agent.boundx (key A, seed 31) rotates on
        # the relay to B (seed 34): bound keys follow in app and
        # relay, B re-registers, A is refused, the passport
        # response shows B, and after a restart -- passport file
        # still naming A, store current B with A retired -- the
        # bound key is B again, not deadlocked back on A.
        from relay import ed25519_keypair
        _seed, new_pub = ed25519_keypair(bytes([34]) * 32)
        new_pub_b64 = base64.b64encode(new_pub).decode()
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            self.write_passport(
                passport_dir, "agent.boundx",
                base64.b64decode(self.keys["victim"]))
            self.patched_env(VELORA_RELAY_STATE=None)
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            db_path = str(Path(tmp) / "app.db")
            try:
                app = self.rest.VAPApplication(
                    require_signatures=False, db_path=db_path)
                try:
                    self.assertIsNotNone(app.relay)
                    self.assertEqual(
                        app.bound_keys["agent.boundx"],
                        self.keys["victim"])
                    # Operator-seeded store record naming A, so
                    # rotation propagation has a store surface.
                    app.store.register_agent({
                        "id": "agent.boundx", "name": "agent.boundx",
                        "version": "1.0.0", "capabilities": [],
                        "protocol_versions": ["1.0"],
                        "public_key": self.keys["victim"],
                        "status": "active"})
                    status, response = self.app_relay_register(
                        app, "agent.boundx", 31)
                    self.assertEqual(status, 201, response)
                    status, response = self.app_relay_rotate(
                        app, "agent.boundx", 31, 34)
                    self.assertEqual(status, 200, response)
                    self.assertEqual(
                        response["propagation"]["store"], "updated")
                    self.assertEqual(app.bound_keys["agent.boundx"],
                                     new_pub_b64)
                    self.assertEqual(
                        app.relay.bound_keys["agent.boundx"],
                        new_pub_b64)
                    passport = app._passport_response("agent.boundx")
                    self.assertEqual(
                        _ed25519_raw(passport["public_key"]["key"]),
                        new_pub)
                    status, response = self.app_relay_register(
                        app, "agent.boundx", 34)
                    self.assertEqual(status, 201, response)
                    self.assertTrue(response["already_registered"])
                    status, response = self.app_relay_register(
                        app, "agent.boundx", 31)
                    self.assertEqual(status, 403, response)
                finally:
                    app.close()
                # Restart simulation: same DB + relay state,
                # passport file still naming retired A.
                app = self.rest.VAPApplication(
                    require_signatures=False, db_path=db_path)
                try:
                    self.assertIsNotNone(app.relay)
                    stored = app.store.get_agent("agent.boundx")
                    self.assertEqual(
                        _ed25519_raw(stored["public_key"]), new_pub)
                    self.assertEqual(app.bound_keys["agent.boundx"],
                                     new_pub_b64)
                    self.assertEqual(
                        app.relay.bound_keys["agent.boundx"],
                        new_pub_b64)
                    passport = app._passport_response("agent.boundx")
                    self.assertEqual(
                        _ed25519_raw(passport["public_key"]["key"]),
                        new_pub)
                    status, response = self.app_relay_register(
                        app, "agent.boundx", 34)
                    self.assertEqual(status, 201, response)
                    self.assertTrue(response["already_registered"])
                    status, response = self.app_relay_register(
                        app, "agent.boundx", 31)
                    self.assertEqual(status, 403, response)
                finally:
                    app.close()
            finally:
                self.rest.PASSPORT_PATH = old_path

    def install_fake_revocation_ledger(self):
        # The trimmed tree stubs RevocationLedger out; install a
        # faithful stand-in (prev_hash chain + Ed25519 signature
        # over the canonical unsigned entry, authority key as PEM
        # bytes) so the test exercises rest's key selection.
        from relay import verify_envelope

        class FakeRevocationLedger:
            def __init__(self, entries=None):
                self.entries = list(entries or [])

            @classmethod
            def from_jsonl(cls, text):
                return cls([json.loads(line) for line in
                            text.splitlines() if line.strip()])

            def is_revoked(self, agent_id):
                return any(e.get("agent_id") == agent_id
                           for e in self.entries)

            def verify_chain(self, authority_keys):
                problems, prev = [], None
                for entry in self.entries:
                    if entry.get("prev_hash") != prev:
                        problems.append("prev_hash mismatch")
                    pub = authority_keys.get(entry.get("authority"))
                    raw = _ed25519_raw(
                        pub.decode() if isinstance(pub, bytes)
                        else pub)
                    if raw is None or not verify_envelope(entry, raw):
                        problems.append("bad signature")
                    prev = entry.get("hash")
                return problems

        old = self.rest.RevocationLedger
        self.rest.RevocationLedger = FakeRevocationLedger
        self.addCleanup(
            lambda: setattr(self.rest, "RevocationLedger", old))

    def revoke_entry(self, agent_id, authority, seed_byte,
                     prev_hash=None):
        from datetime import datetime, timezone
        from relay import ed25519_keypair, sign_envelope
        seed, _pub = ed25519_keypair(bytes([seed_byte]) * 32)
        entry = {
            "type": "passport.revoke", "agent_id": agent_id,
            "authority": authority, "reason": "key compromise",
            "timestamp": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "prev_hash": prev_hash}
        entry["hash"] = hashlib.sha256(json.dumps(
            entry, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        return sign_envelope(entry, seed)

    def test_revoke_after_relay_rotation_old_rejected_new_accepted(self):
        # Agent registers + relay-registers with A (seed 31),
        # rotates to B (seed 34); its passport file still names
        # A. A revoke signed by retired A must be rejected, one
        # signed by current B accepted -- verification is against
        # cross-surface known keys minus retired, not the
        # passport file alone.
        status, response = self.app.dispatch(
            "POST", "/v1/agents", {},
            self.payload("agent.revokex", self.keys["victim"]))
        self.assertEqual(status, 201, response)
        status, response = self.relay_register("agent.revokex", 31)
        self.assertEqual(status, 201, response)
        status, response = self.relay_rotate("agent.revokex", 31, 34)
        self.assertEqual(status, 200, response)
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            self.write_passport(
                passport_dir, "agent.revokex",
                base64.b64decode(self.keys["victim"]))
            revocations = Path(tmp) / "revocations.jsonl"
            self.patched_env(
                VELORA_PASSPORTS_PATH=str(passport_dir),
                VELORA_REVOCATIONS_PATH=str(revocations),
                VELORA_REVOCATION_AUTHORITIES=None)
            self.install_fake_revocation_ledger()
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                status, response = self.app.dispatch(
                    "POST", "/v1/revoke", {}, {"entry": self.revoke_entry(
                        "agent.revokex", "agent.revokex", 31)})
                self.assertEqual(
                    (status, response["error"]),
                    (403, "invalid_signature"), response)
                self.assertFalse(revocations.exists())
                status, response = self.app.dispatch(
                    "POST", "/v1/revoke", {}, {"entry": self.revoke_entry(
                        "agent.revokex", "agent.revokex", 34)})
                self.assertEqual(status, 201, response)
                self.assertEqual(response["revoked"], "agent.revokex")
                lines = revocations.read_text(
                    encoding="utf-8").splitlines()
                self.assertEqual(len(lines), 1)
            finally:
                self.rest.PASSPORT_PATH = old_path

    def test_revoke_blocked_or_unknown_authority_fails_closed(self):
        # Suspended authority (blocked surface record) and an
        # authority with no known key anywhere both fail closed,
        # even with a well-formed signature.
        self.app.store.register_agent({
            "id": "agent.blockedx", "name": "agent.blockedx",
            "version": "1.0.0", "capabilities": [],
            "protocol_versions": ["1.0"],
            "public_key": self.keys["fresh"], "status": "suspended"})
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            self.write_passport(
                passport_dir, "agent.blockedx",
                base64.b64decode(self.keys["fresh"]))
            revocations = Path(tmp) / "revocations.jsonl"
            self.patched_env(
                VELORA_PASSPORTS_PATH=str(passport_dir),
                VELORA_REVOCATIONS_PATH=str(revocations),
                VELORA_REVOCATION_AUTHORITIES=None)
            self.install_fake_revocation_ledger()
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                status, response = self.app.dispatch(
                    "POST", "/v1/revoke", {}, {"entry": self.revoke_entry(
                        "agent.blockedx", "agent.blockedx", 33)})
                self.assertEqual(
                    (status, response["error"]),
                    (403, "authority_blocked"), response)
                status, response = self.app.dispatch(
                    "POST", "/v1/revoke", {}, {"entry": self.revoke_entry(
                        "agent.unknownx", "agent.unknownx", 33)})
                self.assertEqual(
                    (status, response["error"]),
                    (403, "unknown_authority"), response)
                self.assertFalse(revocations.exists())
            finally:
                self.rest.PASSPORT_PATH = old_path

    def test_path_traversal_ids_rejected(self):
        # Traversal / non-grammar ids never reach a filesystem
        # path: _passport_response, /v1/results and /v1/revoke
        # all reject them, while a well-formed unknown id keeps
        # its usual not-found answer.
        with tempfile.TemporaryDirectory() as tmp:
            passport_dir = Path(tmp) / "passports"
            passport_dir.mkdir()
            (Path(tmp) / "secret.json").write_text(json.dumps({
                "agent_id": "agent.secret", "name": "secret",
                "status": "active",
                "public_key": {"algorithm": "ed25519", "key": pem_of(
                    base64.b64decode(self.keys["victim"]))}}),
                encoding="utf-8")
            revocations = Path(tmp) / "revocations.jsonl"
            self.patched_env(
                VELORA_PASSPORTS_PATH=str(passport_dir),
                VELORA_REVOCATIONS_PATH=str(revocations),
                VELORA_REVOCATION_AUTHORITIES=None)
            old_path = self.rest.PASSPORT_PATH
            self.rest.PASSPORT_PATH = passport_dir
            try:
                for bad in ("../secret", "agent.foo/../../secret",
                            "agent.foo/bar", "", None, 123):
                    self.assertIsNone(
                        self.app._passport_response(bad), repr(bad))
                for bad in ("../secret", "../../secret",
                            "agent.foo/bar", "notanagent"):
                    status, response = self.app.dispatch(
                        "POST", "/v1/results", {}, {
                            "agent_id": bad, "task_id": "t-traversal",
                            "summary": "s"})
                    self.assertEqual(
                        (status, response["error"]),
                        (400, "invalid_input"), bad)
                self.assertIsNone(
                    self.app.store.get_task("t-traversal"))
                status, response = self.app.dispatch(
                    "POST", "/v1/results", {}, {
                        "agent_id": "agent.unknownx",
                        "task_id": "t-unknown", "summary": "s"})
                self.assertEqual(
                    (status, response["error"]),
                    (404, "unknown_agent"), response)
                for agent_id, authority in (
                        ("../secret", "../secret"),
                        ("agent.revokex", "../secret"),
                        ("../secret", "agent.revokex")):
                    status, response = self.app.dispatch(
                        "POST", "/v1/revoke", {}, {
                            "entry": self.revoke_entry(
                                agent_id, authority, 31)})
                    self.assertEqual(
                        (status, response["error"]),
                        (400, "invalid_input"), (agent_id, authority))
                self.assertFalse(revocations.exists())
            finally:
                self.rest.PASSPORT_PATH = old_path


if __name__ == "__main__":
    unittest.main()
