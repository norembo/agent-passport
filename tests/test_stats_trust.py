import os, re, sys, unittest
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
    def test_agents_matches_stats(self):
        _, stats = self.app.dispatch("GET", "/v1/stats", {}, {})
        status, body = self.app.dispatch("GET", "/v1/agents", {}, {})
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], stats["agents"])
    def test_system_audit_page(self):
        try:
            self.app.store.register_agent({"id": "system.audit", "name": "Audit sampler", "provider": "agent-passport"})
        except Exception:
            pass
        status, _ = self.app.dispatch("GET", "/agent/system.audit", {}, {})
        self.assertEqual(status, 200)
    def test_trust_newcomer_not_trusted(self):
        status, body = self.app.dispatch("GET", "/v1/trust/agent.jonas", {}, {})
        self.assertEqual(status, 200); self.assertFalse(body["trusted"])
    def test_trailing_slash(self):
        status, _ = self.app.dispatch("GET", "/relay/", {}, {})
        self.assertEqual(status, 200)
    def test_trust_unknown(self):
        status, body = self.app.dispatch("GET", "/v1/trust/agent.nobody", {}, {})
        self.assertEqual(status, 404); self.assertFalse(body["trusted"])

if __name__ == "__main__": unittest.main()


class DashboardVerifiedColumnTest(unittest.TestCase):
    def test_leaderboard_shows_verified_counts(self):
        app = VAPApplication()
        status, body = app.dispatch("GET", "/", {}, {})
        self.assertEqual(status, 200)
        html = body["html"]
        # agent.hermes row: verified column must match the trust endpoint, not 0
        _, trust = app.dispatch("GET", "/v1/trust/agent.hermes", {}, {})
        self.assertGreater(trust["verified_tasks"], 0)
        row = re.search(r"agent\.hermes.*?</tr>", html, re.S).group(0)
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        verified_cell = re.sub(r"<[^>]+>", "", cells[2]).strip()
        self.assertEqual(int(verified_cell), trust["verified_tasks"])


class AgentPageTest(unittest.TestCase):
    def test_agent_page_html(self):
        app = VAPApplication()
        status, body = app.dispatch("GET", "/agent/agent.hermes", {}, {})
        self.assertEqual(status, 200)
        self.assertEqual(body["content_type"], "text/html")
        self.assertIn("agent.hermes", body["html"])
        self.assertIn("verified tasks", body["html"])
    def test_agent_page_unknown_404(self):
        app = VAPApplication()
        status, _ = app.dispatch("GET", "/agent/agent.nobody", {}, {})
        self.assertEqual(status, 404)
