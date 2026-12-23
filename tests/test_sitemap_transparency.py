import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import VAPApplication as Registry

class SitemapTransparencyTests(unittest.TestCase):
    def test_sitemap_includes_transparency(self):
        r = Registry.__new__(Registry); r.relay = None
        code, out = r.dispatch("GET", "/sitemap.xml", {}, {})
        self.assertEqual(code, 200)
        self.assertIn("<loc>https://agentpassport.lt/transparency</loc>", out["text"])
        # canonical form only: no trailing-slash duplicate in sitemap
        self.assertNotIn("agentpassport.lt/transparency/", out["text"])

if __name__ == "__main__":
    unittest.main()
