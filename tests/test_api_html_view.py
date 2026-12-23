import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import _wants_html, _api_html_page

BROWSER = ("text/html,application/xhtml+xml,application/xml;q=0.9,"
           "image/avif,image/webp,*/*;q=0.8")

class WantsHtmlTests(unittest.TestCase):
    def test_browser_gets_html(self):
        self.assertTrue(_wants_html(BROWSER))

    def test_api_clients_keep_json(self):
        self.assertFalse(_wants_html("application/json"))
        self.assertFalse(_wants_html("*/*"))          # curl / fetch default
        self.assertFalse(_wants_html(""))             # no header
        self.assertFalse(_wants_html(None))

    def test_json_preferred_over_html(self):
        self.assertFalse(_wants_html("application/json, text/html;q=0.5"))
        self.assertTrue(_wants_html("text/html, application/json;q=0.5"))

    def test_html_q_zero_is_json(self):
        self.assertFalse(_wants_html("text/html;q=0, */*;q=0.5"))

    def test_tie_breaks_to_json(self):
        self.assertFalse(_wants_html("application/json, text/html"))
        self.assertFalse(_wants_html("text/html, application/json"))

    def test_format_override(self):
        self.assertFalse(_wants_html(BROWSER, "json"))
        self.assertTrue(_wants_html("application/json", "html"))
        self.assertTrue(_wants_html(BROWSER, "bogus"))

class ApiHtmlPageTests(unittest.TestCase):
    def test_stats_cards_and_json(self):
        html = _api_html_page("/v1/stats", 200, {
            "agents": 8, "ledger_entries": 18, "verified_workers": 4,
            "verifiers": 2, "chain_valid": True})
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("/v1/stats", html)
        self.assertIn(">8<", html)
        self.assertIn("valid", html)
        self.assertIn("&quot;agents&quot;: 8", html)  # pretty JSON below
        self.assertIn("/v1/stats?format=json", html)
        self.assertIn("/map", html)

    def test_hostile_values_escaped(self):
        html = _api_html_page("/v1/trust/<script>", 404, {
            "error": "<script>alert(1)</script>", "agent_id": '"><img src=x>'})
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn('"><img', html)
        self.assertIn("&lt;script&gt;", html)

    def test_nested_and_list_values(self):
        html = _api_html_page("/v1/relay/agents", 200,
                              {"agents": [{"agent_id": "agent.muse"}]})
        self.assertIn(">1<", html)  # list shown as count card
        self.assertIn("agent.muse", html)  # still in JSON block

if __name__ == "__main__":
    unittest.main()
