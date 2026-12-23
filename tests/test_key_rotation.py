import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import (Ledger, create_passport, passport_key, reputation,
                      revoke_passport_key, rotate_passport_key,
                      validate_passport)

sys.path.insert(0, str(ROOT / "sdk" / "python"))
from vap import make, sign, verify_signature


def fresh_passport():
    p = create_passport("agent.test", "Test", "test", ["check"],
                        public_key="OLDKEY", key_algorithm="ed25519")
    p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                         "key": "OLDKEY", "status": "active",
                         "created_at": p["created_at"]}]
    return p


class KeyRotationTest(unittest.TestCase):
    def test_rotate_preserves_reputation_and_ledger_event(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key="OLDKEY", key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                             "key": "OLDKEY", "status": "active",
                             "created_at": p["created_at"]}]
        ledger = Ledger.genesis()
        ledger.append_outcome("task-1", "agent.test", "agent.other",
                              "check", "verified", complexity=3, quality=0.9)
        before = reputation(ledger.entries, "agent.test", {"agent.test": p})
        rotate_passport_key(p, "key-2", "NEWKEY")
        ledger.append_key_event("key.rotate", "agent.test", "key-1", "key-2")
        after = reputation(ledger.entries, "agent.test", {"agent.test": p})
        self.assertEqual(before["score"], after["score"])
        self.assertEqual(p["public_key"]["key"], "NEWKEY")
        self.assertEqual(ledger.verify_chain(), [])

    def test_revoke(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key="OLDKEY", key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                             "key": "OLDKEY", "status": "active",
                             "created_at": p["created_at"]}]
        revoke_passport_key(p, "key-1")
        self.assertEqual(p["key_history"][0]["status"], "revoked")
        self.assertEqual(p["public_key"]["algorithm"], "none")

    # --- issue #9 edge cases -------------------------------------------

    def test_rotate_twice_only_latest_active(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", "KEY2")
        rotate_passport_key(p, "key-3", "KEY3")
        statuses = {k["key_id"]: k["status"] for k in p["key_history"]}
        self.assertEqual(statuses, {"key-1": "rotated", "key-2": "rotated",
                                    "key-3": "active"})
        self.assertEqual(p["public_key"]["key"], "KEY3")
        self.assertEqual(passport_key(p), "KEY3")
        self.assertEqual(validate_passport(p), [])

    def test_revoke_rotated_key_keeps_current_active(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", "KEY2")
        revoke_passport_key(p, "key-1")
        statuses = {k["key_id"]: k["status"] for k in p["key_history"]}
        self.assertEqual(statuses, {"key-1": "revoked", "key-2": "active"})
        self.assertEqual(p["public_key"]["key"], "KEY2")
        self.assertEqual(validate_passport(p), [])

    def test_historical_signature_verifies_after_rotation(self):
        p = fresh_passport()
        msg = sign(make("message.send", "agent.test", "agent.other"),
                   "OLDKEY")
        rotate_passport_key(p, "key-2", "KEY2")
        # Old key is no longer usable for new actions...
        self.assertIsNone(passport_key(p, "key-1"))
        # ...but explicitly historical lookup still verifies old signatures.
        historical = passport_key(p, "key-1", historical=True)
        self.assertEqual(historical, "OLDKEY")
        self.assertTrue(verify_signature(msg, historical))
        self.assertFalse(verify_signature(msg, passport_key(p)))

    def test_revoked_key_rejected_for_new_actions(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        self.assertIsNone(passport_key(p, "key-1"))
        self.assertIsNone(passport_key(p))
        # Historical verification of pre-revocation signatures still works.
        self.assertEqual(passport_key(p, "key-1", historical=True), "OLDKEY")

    def test_revoke_active_does_not_fall_back_to_rotated(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", "KEY2")
        revoke_passport_key(p, "key-2")
        self.assertEqual(p["public_key"]["algorithm"], "none")
        self.assertIsNone(passport_key(p))

    def test_rotate_after_revoke_recovers_with_new_key(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        rotate_passport_key(p, "key-2", "KEY2")
        self.assertEqual(p["public_key"]["key"], "KEY2")
        self.assertEqual(validate_passport(p), [])

    def test_duplicate_key_id_rejected_without_mutation(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", "KEY2")
        before = [dict(k) for k in p["key_history"]]
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", "KEY3")
        self.assertEqual(p["key_history"], before)
        self.assertEqual(p["public_key"]["key"], "KEY2")

    def test_revoked_key_cannot_be_reactivated(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", "OLDKEY")

    def test_validate_rejects_duplicate_key_ids(self):
        p = fresh_passport()
        p["key_history"].append({"key_id": "key-1", "algorithm": "ed25519",
                                 "key": "OTHER", "status": "rotated",
                                 "created_at": p["created_at"]})
        self.assertTrue(any("unikalūs" in e for e in validate_passport(p)))

    def test_rotated_key_material_cannot_be_reactivated(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", "KEY2")
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", "OLDKEY")
        # Whitespace variant is the same PEM/base64 material.
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", " OLD KEY ")
        self.assertEqual(p["public_key"]["key"], "KEY2")

    def test_failed_rotation_does_not_mutate(self):
        # Keyless history: rotation auto-appends a "legacy" entry, so
        # key_id="legacy" must fail without leaving duplicates behind.
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key="OLDKEY", key_algorithm="ed25519")
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "legacy", "KEY2")
        self.assertNotIn("key_history", p)
        self.assertEqual(p["public_key"]["key"], "OLDKEY")

    def test_historical_ed25519_signature_after_rotation(self):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey)
        except ImportError:
            self.skipTest("cryptography not installed")
        private = Ed25519PrivateKey.generate()
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=public_pem, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                             "key": public_pem, "status": "active",
                             "created_at": p["created_at"]}]
        signature = private.sign(b"historical message")
        rotate_passport_key(p, "key-2", "KEY2")
        historical = passport_key(p, "key-1", historical=True)
        key = serialization.load_pem_public_key(historical.encode())
        self.assertIsInstance(key, Ed25519PublicKey)
        key.verify(signature, b"historical message")  # raises if invalid
        self.assertIsNone(passport_key(p, "key-1"))

    def test_revoke_unknown_key_raises(self):
        p = fresh_passport()
        with self.assertRaises(ValueError):
            revoke_passport_key(p, "key-nope")


if __name__ == "__main__":
    unittest.main()
