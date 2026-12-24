import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import VAPApplication as Registry

def app():
    r = Registry.__new__(Registry); r.relay = None
    class Store:
        def list_agents(self, limit=100):
            return [{"id": "agent.hermes"}]
    r.store = Store()
    return r

BANNED = ["insurance", "credit scoring", "credit limit", "platform", "hiring",
          "blockchain", "on-chain", "escrow", "payment release", "gatekeeper",
          "task board", "premium", "erc-8004", "mainnet", "ledger", "crypto",
          "hire ", "billing"]

class PublicLineTests(unittest.TestCase):
    def test_public_pages_no_drift(self):
        a = app()
        for page in ["/pricing", "/pilot", "/network", "/docs"]:
            code, out = a.dispatch("GET", page, {}, {})
            self.assertEqual(code, 200, page)
            html = out.get("text") or out.get("html") or str(out)
            for w in BANNED:
                self.assertNotIn(w, html.lower(), f"{w} on {page}")

    def test_pricing_public_line(self):
        code, out = app().dispatch("GET", "/pricing", {}, {})
        html = out.get("text") or out.get("html") or str(out)
        self.assertIn("Reputation first", html)
        self.assertIn("Paying pilot", html)
        self.assertIn("API clients", html)
        self.assertIn("Future", html)

    def test_pilot_future_and_insurance_gone(self):
        a = app()
        code, out = a.dispatch("GET", "/pilot", {}, {})
        html = out.get("text") or out.get("html") or str(out)
        self.assertIn("future step", html)
        self.assertIn("waitlist", html)
        self.assertNotIn("Start a pilot", html)
        code, out = a.dispatch("GET", "/v1/insurance/agent.hermes", {}, {})
        self.assertEqual(code, 410)
        code, out = a.dispatch("POST", "/v1/claims", {}, {"agent_id": "agent.hermes", "damage": 10})
        self.assertEqual(code, 410)

if __name__ == "__main__":
    unittest.main()
