import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from rest import VAPApplication, _api_html_page, _site_chrome, _THEME_JS

PAGES = ["/", "/network", "/pilot", "/pricing", "/docs", "/status",
         "/relay", "/join", "/trust-layer", "/map"]


class TestDaytimeLightTheme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = VAPApplication(db_path=":memory:")

    def test_every_page_has_toggle_script_and_light_css(self):
        for path in PAGES:
            status, body = self.app.dispatch("GET", path, {}, {})
            self.assertEqual(status, 200, path)
            html = body["html"]
            self.assertEqual(html.count("class='theme-toggle'"), 1, path)
            self.assertIn("<script src='/theme.js?v=1'></script>", html, path)
            self.assertIn("html[data-theme='light'] body", html, path)
            self.assertIn("#f6f8fa", html, path)

    def test_api_html_page_has_theme(self):
        html = _site_chrome(_api_html_page("/v1/stats", 200, {"agents": 8}),
                            "/v1/stats")
        self.assertIn("class='theme-toggle'", html)
        self.assertIn("/theme.js", html)
        self.assertIn("data-theme='light'", html)

    def test_theme_js_daytime_and_saved_choice(self):
        status, body = self.app.dispatch("GET", "/theme.js", {}, {})
        self.assertEqual(status, 200)
        self.assertEqual(body["content_type"], "text/javascript")
        js = body["text"]
        self.assertEqual(js, _THEME_JS)
        # Daytime auto: 07:00-19:00 local light, otherwise dark.
        self.assertIn("getHours()", js)
        self.assertIn("h>=7&&h<19?'light':'dark'", js)
        # Saved choice wins and toggle persists it.
        self.assertIn("localStorage.getItem(KEY)", js)
        self.assertIn("localStorage.setItem(KEY,next)", js)
        self.assertIn("saved()||auto()", js)
        self.assertIn("data-theme", js)
        self.assertIn("theme-color", js)

    def test_light_contrast_regressions(self):
        # Map inline near-white <b> and status td:first-child labels
        # must be overridden in light mode (independent audit FAIL).
        for path in ("/map", "/status"):
            _, body = self.app.dispatch("GET", path, {}, {})
            html = body["html"]
            self.assertIn(
                "html[data-theme='light'] .panel b{color:#1f2328!important}",
                html, path)
            self.assertIn("html[data-theme='light'] td:first-child", html, path)
            self.assertIn("html[data-theme='light'] .link{stroke:#0969da99}",
                          html, path)

    def test_chrome_still_idempotent(self):
        page = _site_chrome(
            "<html><head></head><body><div class='wrap'>x</div></body></html>",
            "/")
        self.assertEqual(_site_chrome(page, "/"), page)
        self.assertEqual(page.count("class='theme-toggle'"), 1)


if __name__ == "__main__":
    unittest.main()
