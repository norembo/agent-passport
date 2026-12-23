import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from rest import VAPApplication, _site_chrome, _not_found_html

PAGES = ["/", "/network", "/pilot", "/pricing", "/docs", "/status",
         "/relay", "/join", "/trust-layer", "/map"]

class TestSiteChrome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = VAPApplication(db_path=":memory:")

    def test_every_page_has_same_nav_and_footer(self):
        for path in PAGES:
            status, body = self.app.dispatch("GET", path, {}, {})
            self.assertEqual(status, 200, path)
            html = body["html"]
            self.assertEqual(html.count("class='site-nav'"), 1, path)
            self.assertEqual(html.count("class='site-foot'"), 1, path)
            for href in ("/relay", "/map", "/join", "/trust-layer", "/docs",
                         "/pricing", "/pilot", "/network", "/status", "/transparency"):
                self.assertIn(f"href='{href}'", html, (path, href))
            self.assertIn("theme-color", html, path)

    def test_active_page_highlighted(self):
        _, body = self.app.dispatch("GET", "/relay", {}, {})
        self.assertIn("href='/relay' class='on'", body["html"])

    def test_chrome_idempotent(self):
        page = _site_chrome("<html><head></head><body><div class='wrap'>x</div></body></html>", "/")
        self.assertEqual(_site_chrome(page, "/"), page)

    def test_pretty_404_for_pages_json_for_api(self):
        status, body = self.app.dispatch("GET", "/no-such-page", {}, {})
        self.assertEqual(status, 404)
        self.assertEqual(body["content_type"], "text/html")
        self.assertIn("site-nav", body["html"])
        status, body = self.app.dispatch("GET", "/v1/no-such", {}, {})
        self.assertEqual(status, 404)
        self.assertNotIn("html", body)

    def test_404_escapes_path(self):
        self.assertNotIn("<script>", _not_found_html("/<script>"))

    def test_agent_page_has_nav(self):
        status, body = self.app.dispatch("GET", "/agent/agent.hermes", {}, {})
        if status == 200:
            self.assertIn("site-nav", body["html"])

if __name__ == "__main__":
    unittest.main()

class TestChromeAuditFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = VAPApplication(db_path=":memory:")

    def test_single_footer_inside_wrap(self):
        for path in PAGES:
            _, body = self.app.dispatch("GET", path, {}, {})
            html = body["html"]
            self.assertEqual(html.count("<footer"), 1, path)
            self.assertLess(html.index("site-foot"), html.rindex("</div>"), path)

    def test_404_negotiation(self):
        for path, query, headers in [
            ("/nope", {"format": ["json"]}, {}),
            ("/nope", {}, {"Accept": "application/json"}),
            ("/v1", {}, {"Accept": "text/html"}),
            ("/badge/agent.nope.svg", {}, {"Accept": "image/svg+xml"}),
        ]:
            status, body = self.app.dispatch("GET", path, query, {}, headers)
            self.assertEqual(status, 404, path)
            self.assertNotIn("html", body, path)
        status, body = self.app.dispatch("GET", "/nope", {}, {}, {"Accept": "text/html"})
        self.assertIn("html", body)
