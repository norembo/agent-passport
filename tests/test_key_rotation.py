import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, create_passport, reputation, revoke_passport_key, rotate_passport_key


class KeyRotationTest(unittest.TestCase):
    def test_rotate_preserves_reputation_and_ledger_event(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key="OLDKEY", key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                             "key": "OLDKEY", "status": "active",
                             "created_at": p["created_at"]}]
        ledger = Ledger.genesis(allow_unauthenticated_writes=True)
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


if __name__ == "__main__":
    unittest.main()
