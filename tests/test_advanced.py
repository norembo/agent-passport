import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import (Ledger, issue_delegation, scoped_reputation,
                      selective_disclosure, slash_verifier, verify_delegation)


class AdvancedTest(unittest.TestCase):
    def test_scoped_reputation_separates_capabilities(self):
        ledger = Ledger.genesis("2026-12-01T00:00:00Z", allow_unauthenticated_writes=True)
        for i in range(3):
            ledger.append_outcome(f"t-doc-{i}", "agent.a", "agent.b", "docs",
                                  "verified", complexity=3, quality=1.0,
                                  evidence={"capability": "documentation"},
                                  timestamp="2026-12-02T00:00:00Z")
        scoped = scoped_reputation(ledger.entries, "agent.a", {})
        self.assertIn("documentation", scoped)
        self.assertNotIn("security-audit", scoped)
        self.assertGreater(scoped["documentation"]["score"], 50)

    def test_delegation_token(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        token = issue_delegation("agent.a", "agent.b", "summarize", "task-1",
                                 "2099-01-01T14:00:00Z", priv_pem)
        self.assertTrue(verify_delegation(token, pub_pem, "summarize", "task-1")["valid"])
        self.assertFalse(verify_delegation(token, pub_pem, "deploy", "task-1")["valid"])

    def test_verifier_slashing_and_disclosure(self):
        ledger = Ledger.genesis("2026-12-01T00:00:00Z", allow_unauthenticated_writes=True)
        entry = ledger.append_outcome("task-1", "agent.a", "agent.b", "check",
                                      "verified", complexity=4, quality=1.0,
                                      timestamp="2026-12-02T00:00:00Z")
        slash_verifier(ledger, entry, "agent.auditor", "serious bug found")
        self.assertEqual(ledger.verify_chain(), [])
        disclosure = selective_disclosure(ledger.entries, "agent.a", {})
        self.assertNotIn("task-1", str(disclosure))


if __name__ == "__main__":
    unittest.main()
