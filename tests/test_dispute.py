import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "passport"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from passport import Ledger

class TestDispute(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "ledger.jsonl"
        ledger = Ledger.genesis()
        self.original = ledger.append_outcome("task-bad", "agent.muse", "agent.hermes",
                                              "demo", "verified", complexity=3)
        for i in range(3):
            ledger.append_outcome(f"task-auditor-{i}", "agent.chatgpt", "agent.hermes",
                                  "demo", "verified", complexity=5)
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
    def test_overturn_slashes_worker_and_verifier(self):
        code, body = self.app.dispatch("POST", "/v1/dispute", {},
            {"task_id": "task-bad", "challenger": "agent.challengerx", "reason": "work was bad"})
        self.assertEqual(code, 201, body)
        auditor = body["assigned_auditor"]
        self.assertNotIn(auditor, {"agent.muse", "agent.hermes", "agent.challengerx"})
        code, _ = self.app.dispatch("POST", "/v1/dispute", {},
            {"task_id": "task-bad", "challenger": "agent.challengerx", "reason": "again"})
        self.assertEqual(code, 409)
        code, _ = self.app.dispatch("POST", "/v1/dispute/resolve", {},
            {"dispute_id": body["dispute_id"], "auditor": "agent.muse", "verdict": "overturned"})
        self.assertEqual(code, 403)
        code, res = self.app.dispatch("POST", "/v1/dispute/resolve", {},
            {"dispute_id": body["dispute_id"], "auditor": auditor, "verdict": "overturned",
             "auth": self._auth(body["dispute_id"], auditor, "overturned")})
        self.assertEqual(code, 200, res)
        self.assertEqual(len(res["penalty_entries"]), 2)
        for a in ("agent.muse", "agent.hermes"):
            self.assertLess(res["scores_after"][a], res["scores_before"][a], a)
        ledger = Ledger.from_jsonl(self.ledger_path.read_text())
        self.assertEqual(ledger.verify_chain(), [])
        self.assertEqual(len(ledger.entries), 7)  # genesis + original + 3 auditor + 2 penalties
        code, _ = self.app.dispatch("POST", "/v1/dispute/resolve", {},
            {"dispute_id": body["dispute_id"], "auditor": auditor, "verdict": "overturned",
             "auth": self._auth(body["dispute_id"], auditor, "overturned")})
        self.assertEqual(code, 409)
    def test_self_dispute_and_missing(self):
        code, _ = self.app.dispatch("POST", "/v1/dispute", {},
            {"task_id": "task-bad", "challenger": "agent.muse", "reason": "x"})
        self.assertEqual(code, 403)
        code, _ = self.app.dispatch("POST", "/v1/dispute", {},
            {"task_id": "nope", "challenger": "agent.challengerx", "reason": "x"})
        self.assertEqual(code, 404)
    def test_upheld_no_penalty(self):
        code, body = self.app.dispatch("POST", "/v1/dispute", {},
            {"entry_id": self.original["entry_id"], "challenger": "agent.challengerx", "reason": "check"})
        self.assertEqual(code, 201, body)
        code, res = self.app.dispatch("POST", "/v1/dispute/resolve", {},
            {"dispute_id": body["dispute_id"], "auditor": body["assigned_auditor"], "verdict": "upheld",
             "auth": self._auth(body["dispute_id"], body["assigned_auditor"], "upheld")})
        self.assertEqual(code, 200, res); self.assertEqual(res["penalty_entries"], [])
        self.assertEqual(len(Ledger.from_jsonl(self.ledger_path.read_text()).entries), 5)

if __name__ == "__main__":
    unittest.main()
