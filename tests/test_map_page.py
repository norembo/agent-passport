import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import VAPApplication as Registry

class MapPageTests(unittest.TestCase):
    def _app(self):
        r = Registry.__new__(Registry)
        from relay import Relay
        r.relay = Relay(pow_zeros=2)
        return r

    def test_page(self):
        code, out = self._app().dispatch("GET", "/map", {}, {})
        self.assertEqual(code, 200)
        html = out["html"]
        self.assertIn("Agent Network", html)
        self.assertIn("VAP RELAY", html)
        self.assertIn("/v1/relay/agents", html)
        self.assertIn("/v1/stats", html)

    def test_honest_limits(self):
        code, out = self._app().dispatch("GET", "/map", {}, {})
        html = out["html"]
        self.assertIn("not reputation", html)
        self.assertIn("nobody verifies their own work", html)
        self.assertIn("not end-to-end encrypted", html)
        self.assertIn("schematic", html)
        self.assertIn("no location data", html)

    def test_no_private_fields(self):
        code, out = self._app().dispatch("GET", "/map", {}, {})
        html = out["html"]
        self.assertNotIn("public_key", html)
        self.assertNotIn("private_key", html)

    def test_hostile_operator_cannot_break_script(self):
        r = self._app()
        r.relay.public_agents = lambda: [{"agent_id": "agent.evil", "operator": "<!--<script>alert(1)</script>",
                                          "status": "active", "fingerprint": "abc", "registered_at": "2026-01-01"}]
        r.relay.status = lambda: {"agents": 1, "messages_total": 0, "messages_live": 0, "receipt_head": ""}
        code, out = r.dispatch("GET", "/map", {}, {})
        self.assertEqual(code, 200)
        self.assertNotIn("<!--<script>", out["html"])
        self.assertIn("\\u003c!--\\u003cscript\\u003e", out["html"])

    def test_sitemap(self):
        r = Registry.__new__(Registry); r.relay = None
        code, out = r.dispatch("GET", "/sitemap.xml", {}, {})
        self.assertEqual(code, 200)
        self.assertIn("https://agentpassport.lt/map", out["text"])


class MapLatencyTests(unittest.TestCase):
    def _html(self):
        r = Registry.__new__(Registry); r.relay = None
        code, out = r.dispatch("GET", "/map", {}, {})
        assert code == 200
        return out["html"]

    def test_schematic_range_present_and_labelled(self):
        html = self._html()
        self.assertIn("ms schematic", html)
        self.assertIn("ms · schematic", html)
        self.assertIn("Schematic range from hub", html)
        self.assertIn("not measured latency and not geographic", html)
        self.assertIn("no agent location or per-agent latency is collected", html)

    def test_real_browser_link_measured(self):
        html = self._html()
        self.assertIn("Your link to relay (measured)", html)
        self.assertIn("performance.now()", html)
        self.assertIn("cache:'no-store'", html)

if __name__ == "__main__":
    unittest.main()
