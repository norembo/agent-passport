import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import (Ledger, canary_check, issue_trust_anchor,
                      validate_attestation, verify_trust_anchor)


class FederationTest(unittest.TestCase):
    def test_trust_anchor_roundtrip(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        anchor = issue_trust_anchor("registry.company-a", pub_pem,
                                    "registry.root", priv_pem)
        self.assertTrue(verify_trust_anchor(anchor, pub_pem)["valid"])

    def test_canary_alert_on_quality_drop(self):
        ledger = Ledger.genesis("2026-12-01T00:00:00Z", allow_unauthenticated_writes=True)
        for i in range(6):
            ledger.append_outcome(f"canary-{i}", "agent.a", "agent.b", "canary",
                                  "verified", complexity=1,
                                  quality=1.0 if i < 3 else 0.2,
                                  evidence={"canary": True},
                                  timestamp="2026-12-02T00:00:00Z")
        self.assertEqual(canary_check(ledger.entries, "agent.a")["status"], "alert")

    def test_attestation_validation(self):
        self.assertEqual(validate_attestation({}), [])
        self.assertTrue(validate_attestation({"attestation": {"type": "yubikey"}}))
        self.assertEqual(validate_attestation(
            {"attestation": {"type": "tee", "evidence": "quote..."}}), [])


if __name__ == "__main__":
    unittest.main()
