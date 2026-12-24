import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from rest import VAPApplication as Registry

class RelayPageTests(unittest.TestCase):
    def test_page(self):
        r = Registry.__new__(Registry)
        from relay import Relay
        r.relay = Relay(pow_zeros=2)
        code, out = r.dispatch("GET", "/relay", {}, {})
        self.assertEqual(code, 200)
        self.assertIn("VAP Relay", out["html"])
        self.assertIn("not reputation", out["html"])
        self.assertIn("/v1/relay/status", out["html"])
    def test_mobile_tables_fit(self):
        r = Registry.__new__(Registry); r.relay = None
        for path in ("/relay", "/docs"):
            code, out = r.dispatch("GET", path, {}, {})
            self.assertEqual(code, 200)
            self.assertIn("@media(max-width:640px)", out["html"])
    def test_sitemap(self):
        r = Registry.__new__(Registry); r.relay = None
        code, out = r.dispatch("GET", "/sitemap.xml", {}, {})
        self.assertIn("/relay", out["text"])
if __name__ == "__main__":
    unittest.main()
