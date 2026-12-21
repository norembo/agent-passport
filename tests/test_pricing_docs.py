import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, 'passport'))
sys.path.insert(0, os.path.join(ROOT, 'server'))
from rest import VAPApplication

class PricingDocsTest(unittest.TestCase):
    def setUp(self): self.app = VAPApplication()
    def test_pricing(self):
        status, body = self.app.dispatch("GET", "/pricing", {}, {})
        self.assertEqual(status, 200)
        self.assertIn("Pricing", body["html"]); self.assertIn("€0", body["html"])
    def test_docs(self):
        status, body = self.app.dispatch("GET", "/docs", {}, {})
        self.assertEqual(status, 200)
        self.assertIn("/v1/trust/", body["html"]); self.assertIn("/v1/join", body["html"])
    def test_sitemap_includes_new_pages(self):
        status, body = self.app.dispatch("GET", "/sitemap.xml", {}, {})
        self.assertEqual(status, 200)
        self.assertIn("/pricing", body["text"]); self.assertIn("/docs", body["text"])

if __name__ == "__main__": unittest.main()
