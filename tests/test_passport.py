import copy, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "passport"))
from passport import (Ledger, create_passport, reputation,
                      validate_passport)

NOW = "2026-12-20T12:00:00Z"
PASS = {
    "agent.muse": {"agent_id": "agent.muse", "trust_level": "verified"},
    "agent.hermes": {"agent_id": "agent.hermes",
                     "trust_level": "unverified"},
    "agent.judge": {"agent_id": "agent.judge", "trust_level": "trusted"},
}


def ledger_with(outcomes, verifier="agent.judge", worker="agent.muse",
                complexity=2, timestamp=NOW):
    ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z", allow_unauthenticated_writes=True)
    for i, outcome in enumerate(outcomes):
        ledger.append_outcome(f"task-{i}", worker, verifier, "translate",
                              outcome, complexity=complexity,
                              on_time=True, timestamp=timestamp)
    return ledger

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


class TestPassport(unittest.TestCase):
    def test_create_and_validate(self):
        p = create_passport("agent.muse", "Muse", "Meta", ["translate"])
        self.assertEqual(validate_passport(p), [])
        self.assertEqual(p["trust_level"], "unverified")
        self.assertEqual(p["status"], "active")

    def test_invalid_passport(self):
        p = create_passport("agent.muse", "Muse", "Meta", ["translate"])
        p["agent_id"] = "muse"
        p["trust_level"] = "super"
        p["public_key"] = {"algorithm": "ed25519", "key": None}
        errors = validate_passport(p)
        self.assertGreaterEqual(len(errors), 3)
        with self.assertRaises(ValueError):
            create_passport("blogas", "X", "Y", [])


class TestLedger(unittest.TestCase):
    def test_hash_chain_ok(self):
        ledger = ledger_with(["verified", "verified", "failed"])
        self.assertEqual(ledger.verify_chain(), [])
        self.assertEqual(ledger.entries[1]["prev_hash"],
                         ledger.entries[0]["hash"])

    def test_tamper_detected(self):
        ledger = ledger_with(["verified", "failed"])
        tampered = copy.deepcopy(ledger.entries)
        tampered[2]["outcome"] = "verified"   # nesėkmę „pataiso" į sėkmę
        errors = Ledger(tampered).verify_chain()
        self.assertTrue(any("tamper" in e for e in errors))

    def test_jsonl_roundtrip(self):
        ledger = ledger_with(["verified"])
        again = Ledger.from_jsonl(ledger.to_jsonl())
        self.assertEqual(again.verify_chain(), [])
        self.assertEqual(len(again.entries), len(ledger.entries))

    def test_self_verification_rejected(self):
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
        with self.assertRaises(ValueError):
            ledger.append_outcome("task-1", "agent.muse", "agent.muse",
                                  "translate", "verified")

    def test_duplicate_task_rejected(self):
        ledger = ledger_with(["verified"])
        with self.assertRaises(ValueError):
            ledger.append_outcome("task-0", "agent.muse", "agent.judge",
                                  "translate", "verified")

    def test_vap_verify_integration(self):
        # Verifier authentication is mandatory (audit 2026-12-21):
        # hermes signs with its registered Ed25519 key.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from passport import sign_verify_message
        key = Ed25519PrivateKey.generate()
        priv = key.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        pub = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        passports = {"agent.hermes": {"agent_id": "agent.hermes",
                                      "status": "active",
                                      "public_key": {"algorithm": "ed25519",
                                                     "key": pub}}}
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
        msg = sign_verify_message(
            {"protocol": "VAP", "version": "1.0",
             "message_id": "msg-1", "type": "result.verify",
             "from": "agent.hermes", "to": "agent.muse",
             "verified": True,
             "task": {"id": "task-9", "action": "translate"}}, priv)
        entry = ledger.append_from_vap_verify(msg, complexity=3,
                                              passports=passports)
        self.assertEqual(entry["outcome"], "verified")
        self.assertEqual(entry["worker"], "agent.muse")
        self.assertEqual(entry["evidence"]["vap_message_id"], "msg-1")
        msg2 = sign_verify_message(
            {"protocol": "VAP", "version": "1.0",
             "message_id": "msg-2", "type": "result.verify",
             "from": "agent.hermes", "to": "agent.muse",
             "verified": False,
             "task": {"id": "task-10", "action": "translate"}}, priv)
        entry2 = ledger.append_from_vap_verify(msg2, passports=passports)
        self.assertEqual(entry2["outcome"], "verification_rejected")


class TestReputation(unittest.TestCase):
    def test_newcomer_neutral_low_confidence(self):
        rep = reputation([], "agent.muse", PASS, now=NOW)
        self.assertEqual(rep["score"], 50.0)
        self.assertEqual(rep["confidence"], 0.0)
        self.assertEqual(rep["level"], "newcomer")

    def test_verified_raises_score(self):
        ledger = ledger_with(["verified"] * 5)
        rep = reputation(ledger.entries, "agent.muse", PASS, now=NOW,
                         bootstrap_weights={"agent.judge": 1.0},
                         **bootstrap_auth({"agent.judge": 1.0}))
        self.assertGreater(rep["score"], 65)
        self.assertEqual(rep["counts"]["verified"], 5)
        self.assertNotEqual(rep["level"], "newcomer")

    def test_failures_hurt_more_than_success_helps(self):
        good = reputation(ledger_with(["verified"]).entries,
                          "agent.muse", PASS, now=NOW)
        bad = reputation(ledger_with(["failed"]).entries,
                         "agent.muse", PASS, now=NOW)
        self.assertGreater(50 - bad["score"], good["score"] - 50)

    def test_unverified_verifier_weighs_less(self):
        # Static trust_level no longer grants weight; a registry-
        # designated bootstrap anchor does.
        trusted = reputation(
            ledger_with(["verified"] * 5, verifier="agent.judge").entries,
            "agent.muse", PASS, now=NOW,
            bootstrap_weights={"agent.judge": 1.0},
                         **bootstrap_auth({"agent.judge": 1.0}))
        unverified = reputation(
            ledger_with(["verified"] * 5, verifier="agent.hermes").entries,
            "agent.muse", PASS, now=NOW)
        self.assertGreater(trusted["score"], unverified["score"])
        self.assertGreater(trusted["confidence"],
                           unverified["confidence"])

    def test_decay(self):
        fresh = reputation(ledger_with(["verified"] * 5).entries,
                           "agent.muse", PASS, now=NOW)
        old = reputation(
            ledger_with(["verified"] * 5,
                        timestamp="2025-12-20T12:00:00Z").entries,
            "agent.muse", PASS, now=NOW)
        self.assertGreater(fresh["score"], old["score"])

    def test_late_completion_worth_less(self):
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
        ledger.append_outcome("task-late", "agent.muse", "agent.judge",
                              "translate", "verified", complexity=2,
                              on_time=False, timestamp=NOW)
        late = reputation(ledger.entries, "agent.muse", PASS, now=NOW)
        ontime = reputation(ledger_with(["verified"]).entries,
                            "agent.muse", PASS, now=NOW)
        self.assertLess(late["score"], ontime["score"])


if __name__ == "__main__":
    unittest.main()
