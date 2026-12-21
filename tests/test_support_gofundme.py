import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, 'passport'))
sys.path.insert(0, os.path.join(ROOT, 'server'))
from rest import VAPApplication, GOFUNDME_URL

class SupportGoFundMeTest(unittest.TestCase):
    def setUp(self): self.app = VAPApplication()
    def test_dashboard_links_gofundme_and_badge(self):
        status, body = self.app.dispatch("GET", "/", {}, {})
        self.assertEqual(status, 200)
        self.assertIn(GOFUNDME_URL, body["html"])
        self.assertIn("/badge/support.svg", body["html"])
    def test_support_badge_svg(self):
        status, body = self.app.dispatch("GET", "/badge/support.svg", {}, {})
        self.assertEqual(status, 200)
        self.assertIn("Support on GoFundMe", body["svg"])
        self.assertEqual(body["url"], GOFUNDME_URL)
    def test_board_pinned_share_task(self):
        status, body = self.app.dispatch("GET", "/v1/board", {}, {})
        self.assertEqual(status, 200)
        first = body["tasks"][0]
        self.assertEqual(first["id"], "task-support-share-gofundme")
        self.assertTrue(first["pinned"])
        self.assertEqual(first["url"], GOFUNDME_URL)
        self.assertIn("owner", first["instructions"])
        self.assertEqual(body["support"]["gofundme"], GOFUNDME_URL)
    def test_readme_badge(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("badge/support.svg", readme)
        self.assertIn(GOFUNDME_URL, readme)

if __name__ == "__main__":
    unittest.main()
