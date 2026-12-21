"""Regression tests: audit remediation 2026-12-21.

1. Verifier Ed25519 authentication (CRITICAL)
2. Dynamic trust weighting / bootstrap / anti-inflation / progression
3. Full cryptographic ledger verification in anchor.py
"""
import copy
import importlib.util
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "passport"))
from passport import (Ledger, dynamic_verifier_weights, promoted_trust_level,
                      reputation, sign_verify_message)

_spec = importlib.util.spec_from_file_location(
    "anchor", Path(__file__).resolve().parents[1] / "passport" / "anchor.py")
anchor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(anchor)

NOW = "2026-12-21T12:00:00Z"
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


def passport(agent, pub, status="active", algorithm="ed25519"):
    return {"agent_id": agent, "status": status,
            "public_key": {"algorithm": algorithm, "key": pub}}


def msg(verifier="agent.hermes", worker="agent.muse", task="task-1"):
    return {"protocol": "VAP", "version": "1.0", "message_id": "m1",
            "type": "result.verify", "from": verifier, "to": worker,
            "verified": True, "task": {"id": task, "action": "check"}}


def bootstrap_auth(weights):
    """F-04: operator-signed bootstrap authorization for tests."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from passport import sign_bootstrap_authorization
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    auth = sign_bootstrap_authorization(
        priv, "operator.test", weights,
        issued_at="2026-01-01T00:00:00Z", expires_at="2027-01-01T00:00:00Z")
    return {"bootstrap_authorization": auth,
            "trusted_operator_public_keys": {"operator.test": pub}}


class VerifierAuthTests(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = make_key()
        self.passports = {"agent.hermes": passport("agent.hermes", self.pub)}

    def test_valid_signature_accepted(self):
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
        entry = ledger.append_from_vap_verify(
            sign_verify_message(msg(), self.priv), passports=self.passports)
        self.assertEqual(entry["outcome"], "verified")
        self.assertEqual(entry["evidence"]["verifier_signature"], "ed25519")

    def test_unsigned_rejected(self):
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                msg(), passports=self.passports)

    def test_forged_signature_rejected(self):
        other_priv, _ = make_key()
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                sign_verify_message(msg(), other_priv),
                passports=self.passports)

    def test_tampered_message_rejected(self):
        signed = sign_verify_message(msg(), self.priv)
        signed["verified"] = False
        signed["to"] = "agent.evil"
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                signed, passports=self.passports)

    def test_unregistered_verifier_rejected(self):
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                sign_verify_message(msg("agent.ghost"), self.priv),
                passports=self.passports)

    def test_no_key_passport_rejected(self):
        pp = {"agent.hermes": passport("agent.hermes", None, algorithm="none")}
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                sign_verify_message(msg(), self.priv), passports=pp)

    def test_revoked_and_inactive_rejected(self):
        signed = sign_verify_message(msg(), self.priv)
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                signed, passports=self.passports,
                revoked_agents={"agent.hermes"})
        pp = {"agent.hermes": passport("agent.hermes", self.pub,
                                       status="suspended")}
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(signed, passports=pp)

    def test_revoked_key_history_rejected(self):
        pp = {"agent.hermes": dict(
            passport("agent.hermes", self.pub),
            key_history=[{"key_id": "k1", "key": self.pub,
                          "status": "revoked"}])}
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                sign_verify_message(msg(), self.priv), passports=pp)

    def test_wrong_algorithm_rejected(self):
        signed = sign_verify_message(msg(), self.priv)
        signed["signature"]["algorithm"] = "hmac-sha256"
        with self.assertRaises(ValueError):
            Ledger.genesis(allow_unauthenticated_writes=True).append_from_vap_verify(
                signed, passports=self.passports)


class DynamicTrustTests(unittest.TestCase):
    def build(self, specs):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z", allow_unauthenticated_writes=True)
        for i, (worker, verifier) in enumerate(specs):
            ledger.append_outcome(f"t-{i}", worker, verifier, "check",
                                  "verified", complexity=3, quality=1.0,
                                  timestamp="2026-12-20T01:00:00Z")
        return ledger.entries

    def test_static_trust_level_grants_no_weight(self):
        entries = self.build([("agent.worker", "agent.judge")] * 5)
        pp = {"agent.judge": {"trust_level": "trusted"}}
        weights = dynamic_verifier_weights(entries, pp, now=NOW)
        self.assertEqual(weights["agent.judge"], 0.25)

    def test_new_agents_cannot_inflate_each_other(self):
        # A and B verify each other 10x: weights stay near floor,
        # neither reaches verified promotion.
        specs = []
        for _ in range(10):
            specs += [("agent.a", "agent.b"), ("agent.b", "agent.a")]
        entries = self.build(specs)
        weights = dynamic_verifier_weights(entries, {}, now=NOW)
        self.assertLess(weights["agent.a"], 0.45)
        self.assertLess(weights["agent.b"], 0.45)
        self.assertEqual(promoted_trust_level(entries, "agent.a", {}, now=NOW),
                         "unverified")

    def test_legitimate_progression_possible(self):
        # Judge earns weight from 10 verified by 2 distinct verifiers,
        # then worker verified by judge + second established verifier
        # reaches promotion.
        specs = ([("agent.judge", "agent.v1")] * 5
                 + [("agent.judge", "agent.v2")] * 5
                 + [("agent.judge2", "agent.v1")] * 5
                 + [("agent.judge2", "agent.v2")] * 5
                 + [("agent.worker", "agent.judge")] * 3
                 + [("agent.worker", "agent.judge2")] * 3)
        entries = self.build(specs)
        weights = dynamic_verifier_weights(entries, {}, now=NOW)
        self.assertGreater(weights["agent.judge"], 0.6)
        self.assertEqual(
            promoted_trust_level(entries, "agent.worker", {}, now=NOW),
            "verified")

    def test_deterministic(self):
        entries = self.build([("agent.a", "agent.b")] * 4
                             + [("agent.b", "agent.c")] * 4)
        w1 = dynamic_verifier_weights(entries, {}, now=NOW)
        w2 = dynamic_verifier_weights(entries, {}, now=NOW)
        self.assertEqual(w1, w2)
        self.assertEqual(reputation(entries, "agent.a", {}, now=NOW)["score"],
                         reputation(entries, "agent.a", {}, now=NOW)["score"])

    def test_bootstrap_weight_capped(self):
        entries = self.build([("agent.worker", "agent.owner")])
        weights = dynamic_verifier_weights(
            entries, {}, now=NOW, bootstrap_weights={"agent.owner": 5.0},
            **bootstrap_auth({"agent.owner": 5.0}))
        self.assertEqual(weights["agent.owner"], 1.0)


class AnchorLedgerTests(unittest.TestCase):
    def test_real_ledger_full_verification(self):
        entries = anchor.load_ledger(ROOT / "registry" / "ledger.jsonl")
        self.assertEqual(anchor.verify_ledger(
            entries,
            "8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721",
            18), [])

    def test_historical_tamper_detected(self):
        entries = anchor.load_ledger(ROOT / "registry" / "ledger.jsonl")
        tampered = copy.deepcopy(entries)
        tampered[3]["quality"] = 1.0
        self.assertTrue(any("entry 3" in p
                            for p in anchor.verify_chain(tampered)))

    def test_final_tamper_detected(self):
        entries = anchor.load_ledger(ROOT / "registry" / "ledger.jsonl")
        tampered = copy.deepcopy(entries)
        tampered[-1]["evidence"] = {"forged": True}
        self.assertTrue(any("entry 17" in p
                            for p in anchor.verify_chain(tampered)))

    def test_index_and_prev_hash_and_malformed(self):
        entries = anchor.load_ledger(ROOT / "registry" / "ledger.jsonl")
        bad = copy.deepcopy(entries)
        bad[5]["index"] = 99
        self.assertTrue(anchor.verify_chain(bad))
        bad = copy.deepcopy(entries)
        bad[5]["prev_hash"] = "0" * 64
        self.assertTrue(anchor.verify_chain(bad))
        self.assertTrue(anchor.verify_chain([{"index": 0}]))
        self.assertTrue(anchor.verify_chain([]))
        self.assertTrue(anchor.verify_chain(["not-a-dict"]))

    def test_verify_anchor_rejects_inconsistent_payload(self):
        entries = anchor.load_ledger(ROOT / "registry" / "ledger.jsonl")
        payload = {"v": 1, "root": entries[-1]["hash"], "entries": 999,
                   "last_index": 17, "anchored_at": NOW}
        self.assertFalse(anchor.verify_anchor(payload, entries))
        payload["entries"] = 18
        self.assertTrue(anchor.verify_anchor(payload, entries))


if __name__ == "__main__":
    unittest.main()
