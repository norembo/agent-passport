import os, sys, unittest
ROOT=os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT,'passport'))
sys.path.insert(0, os.path.join(ROOT,'server'))
from rest import VAPApplication

class StatsTrustTest(unittest.TestCase):
    def setUp(self): self.app = VAPApplication()
    def test_stats(self):
        status, body = self.app.dispatch("GET", "/v1/stats", {}, {})
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["agents"], 5)
        self.assertGreaterEqual(body["ledger_entries"], 16)
        self.assertTrue(body["chain_valid"])
    def test_trust_known(self):
        status, body = self.app.dispatch("GET", "/v1/trust/agent.muse", {"min_score": ["50"]}, {})
        self.assertEqual(status, 200); self.assertTrue(body["trusted"])
        self.assertGreaterEqual(body["verified_tasks"], 3)
    def test_trust_unknown(self):
        status, body = self.app.dispatch("GET", "/v1/trust/agent.nobody", {}, {})
        self.assertEqual(status, 404); self.assertFalse(body["trusted"])

if __name__ == "__main__": unittest.main()
