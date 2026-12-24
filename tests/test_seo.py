import os, sys, unittest, json, re
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import VAPApplication as Registry

def app():
    r = Registry.__new__(Registry); r.relay = None
    class Store:
        def list_agents(self, limit=100):
            return [{"id": "agent.hermes"}, {"id": "agent.muse"}, {"id": "bad id!"}]
    r.store = Store()
    return r

class SeoTests(unittest.TestCase):
    def test_sitemap_complete_with_agents_lastmod(self):
        code, out = app().dispatch("GET", "/sitemap.xml", {}, {})
        self.assertEqual(code, 200)
        for u in ["/", "/network", "/pilot", "/pricing", "/docs", "/status",
                  "/transparency", "/relay", "/join", "/trust-layer", "/map",
                  "/agent/agent.hermes", "/agent/agent.muse"]:
            self.assertIn(f"<loc>https://agentpassport.lt{u}</loc>", out["text"])
        self.assertIn("<lastmod>", out["text"])
        self.assertIn("<priority>1.0</priority>", out["text"])
        self.assertNotIn("bad id", out["text"])
        self.assertNotIn("agentpassport.lt/transparency/", out["text"])

    def test_robots(self):
        code, out = app().dispatch("GET", "/robots.txt", {}, {})
        self.assertEqual(code, 200)
        self.assertIn("Allow: /", out["text"])
        self.assertIn("Disallow: /v1/", out["text"])
        self.assertIn("Disallow: /mcp", out["text"])
        self.assertIn("Sitemap: https://agentpassport.lt/sitemap.xml", out["text"])

    def test_seo_head_og_jsonld_escape(self):
        head = app()._seo_head("A 'quoted' <b>title</b>", "Desc & more", "/relay")
        self.assertIn("og:image", head)
        self.assertIn("summary_large_image", head)
        self.assertIn("canonical' href='https://agentpassport.lt/relay'", head)
        self.assertNotIn("<b>title</b>", head)
        m = re.search(r"application/ld\+json'>(.*?)</script>", head)
        data = json.loads(m.group(1))
        self.assertEqual(data["@type"], "WebPage")

    def test_og_image_route(self):
        code, out = app().dispatch("GET", "/og-image.png", {}, {})
        self.assertEqual(code, 200)
        self.assertTrue(out["binary"].startswith(b"\x89PNG"))
        code, out = app().dispatch("GET", "/og-image.svg", {}, {})
        self.assertEqual(code, 200)
        self.assertIn("Verified-work reputation", out["svg"])

    def test_no_crypto_language_in_seo(self):
        head = app()._seo_head("Agent Passport", "Verified-work reputation", "/")
        for w in ["blockchain", "on-chain", "crypto", "token"]:
            self.assertNotIn(w, head.lower())

if __name__ == "__main__":
    unittest.main()
