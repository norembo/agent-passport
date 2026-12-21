"""Regression tests: SECURITY REMEDIATION V2 (2026-12-21).

F-01 graph collusion, F-02 append_outcome operator authorization,
F-03 canonical JSON vectors, F-04 bootstrap authorization.
"""
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "passport"))
from passport import (Ledger, analyze_collusion, append_outcome_subject,
                      canonical, dynamic_verifier_weights,
                      promoted_trust_level, reputation,
                      sign_bootstrap_authorization,
                      sign_operator_authorization, sign_verify_message)

NOW = "2026-12-21T12:00:00Z"
TS = "2026-12-20T01:00:00Z"
ROOT = Path(__file__).resolve().parents[1]


def make_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return priv, pub


def entries(specs, complexity=3):
    """Verified-outcome entry dicts from (worker, verifier) specs."""
    return [{"type": "task_outcome", "task_id": f"t-{i}", "worker": w,
             "verifier": v, "action": "check", "outcome": "verified",
             "complexity": complexity, "on_time": True, "quality": 1.0,
             "timestamp": TS, "evidence": {}}
            for i, (w, v) in enumerate(specs)]


def ring(names, times=5):
    specs = []
    for _ in range(times):
        for i, worker in enumerate(names):
            specs.append((worker, names[(i + 1) % len(names)]))
    return specs


class GraphCollusionTests(unittest.TestCase):
    def test_two_agent_reciprocal_ring(self):
        e = entries(ring(["agent.a", "agent.b"], 10))
        analysis = analyze_collusion(e)
        self.assertEqual(len(analysis["flagged_clusters"]), 1)
        self.assertEqual(analysis["flagged_clusters"][0]["agents"],
                         ["agent.a", "agent.b"])
        weights = dynamic_verifier_weights(e, {}, now=NOW)
        self.assertEqual(weights["agent.a"], 0.25)
        self.assertEqual(promoted_trust_level(e, "agent.a", {}, now=NOW),
                         "unverified")

    def test_three_agent_ring(self):
        names = ["agent.a", "agent.b", "agent.c"]
        e = entries(ring(names, 5))
        analysis = analyze_collusion(e)
        self.assertEqual(analysis["flagged_pairs"], [])  # pairwise evaded
        self.assertEqual(analysis["flagged_clusters"][0]["agents"], names)
        for name in names:
            self.assertEqual(
                promoted_trust_level(e, name, {}, now=NOW), "unverified")
            self.assertLess(reputation(e, name, {}, now=NOW)["score"], 60)

    def test_six_agent_coordinated_cluster(self):
        names = [f"agent.s{i}" for i in range(6)]
        # Distributed: each verified by two different cluster members.
        specs = []
        for _ in range(3):
            for i, worker in enumerate(names):
                specs.append((worker, names[(i + 1) % 6]))
                specs.append((worker, names[(i + 2) % 6]))
        e = entries(specs)
        analysis = analyze_collusion(e)
        self.assertEqual(analysis["flagged_clusters"][0]["agents"], names)
        weights = dynamic_verifier_weights(e, {}, now=NOW)
        for name in names:
            self.assertEqual(weights[name], 0.25)

    def test_beneficiary_expansion(self):
        # Ring core + beneficiary who only receives from the ring.
        specs = ring(["agent.a", "agent.b", "agent.c"], 5)
        specs += [("agent.beneficiary", "agent.a")] * 3
        specs += [("agent.beneficiary", "agent.b")] * 3
        analysis = analyze_collusion(entries(specs))
        self.assertIn("agent.beneficiary",
                      analysis["flagged_clusters"][0]["agents"])

    def test_legitimate_independent_verification(self):
        # Established verifiers, no cycles: progression still works and
        # sharing a verifier does not flag legitimate workers.
        specs = ([("agent.judge", "agent.v1")] * 5
                 + [("agent.judge", "agent.v2")] * 5
                 + [("agent.judge2", "agent.v1")] * 5
                 + [("agent.judge2", "agent.v2")] * 5
                 + [("agent.worker", "agent.judge")] * 3
                 + [("agent.worker", "agent.judge2")] * 3
                 + [("agent.other", "agent.judge")] * 3)
        e = entries(specs)
        self.assertEqual(analyze_collusion(e)["flagged_clusters"], [])
        self.assertEqual(analyze_collusion(e)["flagged_pairs"], [])
        self.assertEqual(
            promoted_trust_level(e, "agent.worker", {}, now=NOW), "verified")

    def test_gradual_sybil_promotion_blocked(self):
        # Ring members also collect a little external verification;
        # internal share stays dominant, promotion must not happen.
        names = [f"agent.s{i}" for i in range(6)]
        specs = ring(names, 10)
        for name in names:
            specs += [(name, "agent.external")] * 2
        e = entries(specs)
        self.assertEqual(analyze_collusion(e)["flagged_clusters"][0]["agents"],
                         names)
        for name in names:
            self.assertEqual(
                promoted_trust_level(e, name, {}, now=NOW), "unverified")

    def test_deterministic_under_reordering(self):
        e = entries(ring(["agent.a", "agent.b", "agent.c"], 5))
        self.assertEqual(analyze_collusion(e),
                         analyze_collusion(list(reversed(e))))


class AppendOutcomeAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = make_key()
        self.trusted = {"operator.test": self.pub}
        # F-02: subject is the FULL payload append() writes below.
        self.subject = append_outcome_subject(
            "t-1", "agent.worker", "agent.judge", "check", "verified",
            complexity=2)

    def auth(self, **kw):
        return sign_operator_authorization(
            self.priv, "operator.test", "ledger.append_outcome",
            subject=self.subject, **kw)

    def ledger(self):
        return Ledger.genesis(operator_public_keys=self.trusted)

    def append(self, ledger, authorization=None, task_id="t-1"):
        return ledger.append_outcome(
            task_id, "agent.worker", "agent.judge", "check", "verified",
            complexity=2, operator_authorization=authorization)

    def test_unauthorized_direct_write_rejected(self):
        with self.assertRaises(ValueError):
            self.append(self.ledger())
        with self.assertRaises(ValueError):
            self.append(Ledger.genesis())  # no trusted operators at all

    def test_valid_operator_authorization_accepted(self):
        entry = self.append(self.ledger(), self.auth())
        self.assertEqual(entry["outcome"], "verified")
        self.assertEqual(entry["evidence"]["operator_authorization"]
                         ["operator"], "operator.test")

    def test_forged_and_untrusted_rejected(self):
        other_priv, _ = make_key()
        forged = sign_operator_authorization(
            other_priv, "operator.test", "ledger.append_outcome",
            subject=self.subject)
        with self.assertRaises(ValueError):
            self.append(self.ledger(), forged)
        untrusted = sign_operator_authorization(
            other_priv, "operator.evil", "ledger.append_outcome",
            subject=self.subject)
        with self.assertRaises(ValueError):
            self.append(self.ledger(), untrusted)

    def test_subject_scope_and_expiry_enforced(self):
        with self.assertRaises(ValueError):  # different task
            self.append(self.ledger(), self.auth(), task_id="t-2")
        wrong_scope = sign_operator_authorization(
            self.priv, "operator.test", "ledger.freeze_agent",
            subject=self.subject)
        with self.assertRaises(ValueError):
            self.append(self.ledger(), wrong_scope)
        expired = self.auth(issued_at="2020-01-01T00:00:00Z",
                            expires_at="2020-01-02T00:00:00Z")
        with self.assertRaises(ValueError):
            self.append(self.ledger(), expired)

    def test_tampered_payload_after_signing_rejected(self):
        # Regression (independent audit F-02): changing any
        # reputation-affecting field after the operator signed must
        # be rejected, not silently recorded.
        auth = self.auth()
        base = dict(task_id="t-1", worker="agent.worker",
                    verifier="agent.judge", action="check",
                    outcome="verified", complexity=2, on_time=None,
                    quality=None, evidence=None, timestamp=None)
        tampered = [
            {"complexity": 5}, {"quality": 1.0}, {"action": "other"},
            {"on_time": True}, {"evidence": {"note": "forged"}},
            {"timestamp": "2020-01-01T00:00:00Z"},
            {"outcome": "failed"},
        ]
        for change in tampered:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    self.ledger().append_outcome(
                        **{**base, **change},
                        operator_authorization=auth)
        # Untampered payload still accepted exactly once.
        entry = self.ledger().append_outcome(
            **base, operator_authorization=auth)
        self.assertEqual(entry["complexity"], 2)

    def test_vap_path_needs_no_operator(self):
        verifier_priv, verifier_pub = make_key()
        passports = {"agent.judge": {
            "agent_id": "agent.judge", "status": "active",
            "public_key": {"algorithm": "ed25519", "key": verifier_pub}}}
        msg = sign_verify_message(
            {"protocol": "VAP", "version": "1.0", "message_id": "m1",
             "type": "result.verify", "from": "agent.judge",
             "to": "agent.worker", "verified": True,
             "task": {"id": "t-9", "action": "check"}}, verifier_priv)
        entry = Ledger.genesis().append_from_vap_verify(
            msg, passports=passports)
        self.assertEqual(entry["outcome"], "verified")

    def test_explicit_test_mode_only(self):
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
        self.assertEqual(self.append(ledger)["outcome"], "verified")


class BootstrapAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = make_key()
        self.trusted = {"operator.test": self.pub}
        self.entries = entries([("agent.worker", "agent.owner")] * 5)
        self.weights = {"agent.owner": 1.0}

    def test_plain_bootstrap_weights_rejected(self):
        with self.assertRaises(ValueError):
            dynamic_verifier_weights(self.entries, {}, now=NOW,
                                     bootstrap_weights=self.weights)
        with self.assertRaises(ValueError):
            reputation(self.entries, "agent.worker", {}, now=NOW,
                       bootstrap_weights=self.weights)

    def test_self_assigned_bootstrap_rejected(self):
        evil_priv, _ = make_key()
        auth = sign_bootstrap_authorization(
            evil_priv, "operator.test", self.weights,
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2027-01-01T00:00:00Z")
        with self.assertRaises(ValueError):
            dynamic_verifier_weights(
                self.entries, {}, now=NOW, bootstrap_weights=self.weights,
                bootstrap_authorization=auth,
                trusted_operator_public_keys=self.trusted)

    def test_valid_operator_bootstrap(self):
        auth = sign_bootstrap_authorization(
            self.priv, "operator.test", self.weights,
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2027-01-01T00:00:00Z")
        weights = dynamic_verifier_weights(
            self.entries, {}, now=NOW, bootstrap_weights=self.weights,
            bootstrap_authorization=auth,
            trusted_operator_public_keys=self.trusted)
        self.assertEqual(weights["agent.owner"], 1.0)
        # Tampered weight map no longer matches the signed subject.
        with self.assertRaises(ValueError):
            dynamic_verifier_weights(
                self.entries, {}, now=NOW,
                bootstrap_weights={"agent.owner": 0.5},
                bootstrap_authorization=auth,
                trusted_operator_public_keys=self.trusted)


class CanonicalJsonTests(unittest.TestCase):
    def test_shared_vectors(self):
        data = json.loads((ROOT / "passport" / "canonical_vectors.json")
                          .read_text(encoding="utf-8"))
        self.assertEqual(data["spec"], "AP-CJSON-1")
        for vector in data["vectors"]:
            with self.subTest(vector=vector["name"]):
                result = canonical(vector["value"])
                self.assertEqual(result, vector["canonical"])
                self.assertEqual(
                    hashlib.sha256(result.encode("utf-8")).hexdigest(),
                    vector["sha256"])
        for vector in data["reject_vectors"]:
            with self.subTest(reject=vector["name"]):
                with self.assertRaises(ValueError):
                    canonical(vector["value"])

    def test_edge_cases(self):
        self.assertEqual(canonical(1), canonical(1.0))
        self.assertEqual(canonical(-0.0), "0")
        self.assertEqual(canonical({"b": 1, "a": 2}), '{"a":2,"b":1}')
        for bad in (float("nan"), float("inf"), 2 ** 60,
                    9007199254740993, 1e21, 1e20, {1: "x"},
                    b"bytes", {1, 2}):
            with self.assertRaises(ValueError):
                canonical(bad)

    def test_historical_ledger_hashes_unchanged(self):
        ledger_entries = [json.loads(line) for line in
                          (ROOT / "registry" / "ledger.jsonl")
                          .read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(ledger_entries), 18)
        self.assertEqual(Ledger(ledger_entries).verify_chain(), [])
        self.assertEqual(
            ledger_entries[-1]["hash"],
            "8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721")


if __name__ == "__main__":
    unittest.main()
