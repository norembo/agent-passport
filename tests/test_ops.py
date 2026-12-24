import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import (Ledger, compliance_export, freeze_agent, is_frozen,
                      lineage_inheritance, offline_snapshot, open_dispute,
                      resolve_dispute, sla_metrics, verify_snapshot)


class OpsTest(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger.genesis("2026-12-01T00:00:00Z")
        self.entry = self.ledger.append_outcome(
            "task-1", "agent.alpha", "agent.beta", "check", "verification_rejected",
            complexity=3, on_time=True,
            evidence={"response_seconds": 120, "cost": 0.05, "tokens": 4000},
            timestamp="2026-12-02T00:00:00Z")

    def test_dispute_majority(self):
        dispute = open_dispute(self.ledger, self.entry, "verifier was wrong")
        resolution = resolve_dispute(self.ledger, dispute,
                                     ["agent.gamma", "agent.delta", "agent.epsilon"], 2)
        self.assertTrue(resolution["evidence"]["appeal_upheld"])
        self.assertEqual(self.ledger.verify_chain(), [])

    def test_sla_freeze_export_lineage(self):
        sla = sla_metrics(self.ledger.entries, "agent.alpha")
        self.assertEqual(sla["on_time_rate"], 1.0)
        self.assertEqual(sla["avg_cost"], 0.05)
        freeze_agent(self.ledger, "agent.alpha", "agent.operator", "prompt injection")
        self.assertTrue(is_frozen(self.ledger.entries, "agent.alpha"))
        export = compliance_export(self.ledger.entries, "agent.alpha")
        self.assertGreaterEqual(export["entries"], 2)
        lineage = lineage_inheritance(self.ledger.entries, "agent.alpha")
        self.assertIn("inherited_score", lineage)

    def test_offline_snapshot(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        snap = offline_snapshot(self.ledger.entries, "agent.alpha", {}, priv_pem, "agent.registry")
        self.assertTrue(verify_snapshot(snap, pub_pem)["valid"])


if __name__ == "__main__":
    unittest.main()
