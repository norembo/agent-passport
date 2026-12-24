import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "passport"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from passport import Ledger
from assign import sample_verified_entries, sample_rank

class TestAuditSample(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "ledger.jsonl"
        ledger = Ledger.genesis()
        self.original = ledger.append_outcome("task-old", "agent.muse", "agent.hermes",
                                              "demo", "verified", complexity=3)
        for i in range(3):
            ledger.append_outcome(f"task-auditor-{i}", "agent.chatgpt", "agent.hermes",
                                  "demo", "verified", complexity=5)
        ledger.append_outcome("task-failed", "agent.muse", "agent.hermes",
                              "demo", "failed", complexity=1)
        self.entries = ledger.entries
        self.ledger_path.write_text(ledger.to_jsonl())
        os.environ["VELORA_LEDGER_PATH"] = str(self.ledger_path)
        from rest import VAPApplication
        self.app = VAPApplication()
        self._register()
    def tearDown(self):
        self.app.close(); os.environ.pop("VELORA_LEDGER_PATH", None); self.tmp.cleanup()

    SEEDS = {"agent.muse": 43, "agent.hermes": 44, "agent.chatgpt": 45}
    def _register(self):
        import base64
        from relay import ed25519_keypair
        for aid, b in list(self.SEEDS.items()) + [("agent.challengerx", 46)]:
            _s, pub = ed25519_keypair(bytes([b]) * 32)
            self.app.store.register_agent(
                {"id": aid, "name": aid, "version": "1.0.0",
                 "capabilities": [], "protocol_versions": ["1.0"],
                 "status": "active",
                 "public_key": base64.b64encode(pub).decode()})
    def _auth(self, dispute_id, auditor, verdict):
        from relay import ed25519_keypair, make_envelope
        seed, _p = ed25519_keypair(bytes([self.SEEDS[auditor]]) * 32)
        return make_envelope("dispute.resolve", auditor, "agent.velora",
                             seed, dispute_id=dispute_id, verdict=verdict,
                             auditor=auditor)
    def test_sampling_is_deterministic_and_rate_bounded(self):
        a = sample_verified_entries(self.entries, 0.5, "seed-1")
        b = sample_verified_entries(self.entries, 0.5, "seed-1")
        self.assertEqual([e["entry_id"] for _, e in a], [e["entry_id"] for _, e in b])
        self.assertEqual(sample_verified_entries(self.entries, 0.0, "seed-1"), [])
        allv = sample_verified_entries(self.entries, 1.0, "seed-1")
        self.assertEqual(len(allv), 4)  # failed outcome never sampled
        for rank, e in a:
            self.assertLess(rank, 0.5)
            self.assertEqual(rank, sample_rank(e["entry_id"], "seed-1"))

    def test_preview_and_open_recheck_then_resolve(self):
        code, body = self.app.dispatch("GET", "/v1/audit/sample",
                                       {"rate": ["1.0"], "seed": ["epoch-1"]}, {})
        self.assertEqual(code, 200, body)
        self.assertEqual(body["verified_entries"], 4)
        self.assertEqual(len(body["sampled"]), 4)
        code, body = self.app.dispatch("POST", "/v1/audit/sample", {},
                                       {"rate": 1.0, "seed": "epoch-1", "limit": 1})
        self.assertEqual(code, 201, body)
        self.assertEqual(len(body["created"]), 1, body)
        audit = body["created"][0]
        self.assertNotIn(audit["assigned_auditor"], {audit["worker"], audit["verifier"]})
        # Same seed again: the sampled entry is not re-opened twice.
        code, body2 = self.app.dispatch("POST", "/v1/audit/sample", {},
                                        {"rate": 1.0, "seed": "epoch-1", "limit": 1})
        self.assertEqual(code, 201, body2)
        self.assertNotIn(audit["entry_id"], [c["entry_id"] for c in body2["created"]])
        # Auditor resolves through the dispute path; overturn slashes.
        code, res = self.app.dispatch("POST", "/v1/dispute/resolve", {},
            {"dispute_id": audit["audit_id"], "auditor": audit["assigned_auditor"],
             "verdict": "overturned",
             "auth": self._auth(audit["audit_id"], audit["assigned_auditor"], "overturned")})
        self.assertEqual(code, 200, res)
        self.assertEqual(len(res["penalty_entries"]), 2)
        ledger = Ledger.from_jsonl(self.ledger_path.read_text())
        self.assertEqual(ledger.verify_chain(), [])

    def test_invalid_rate(self):
        code, _ = self.app.dispatch("GET", "/v1/audit/sample", {"rate": ["2"]}, {})
        self.assertEqual(code, 400)
        code, _ = self.app.dispatch("POST", "/v1/audit/sample", {}, {"rate": "x"})
        self.assertEqual(code, 400)

if __name__ == "__main__":
    unittest.main()
