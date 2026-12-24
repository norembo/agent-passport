#!/usr/bin/env python3
"""Trust-layer SEO page: route, sitemap, FAQ schema, honest limits."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TrustLayerPageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "server", "rest.py"), encoding="utf-8") as f:
            cls.src = f.read()

    def test_route(self):
        self.assertIn('path == "/trust-layer"', self.src)
        self.assertIn("_trust_layer_html", self.src)

    def test_sitemap(self):
        self.assertIn('("/trust-layer", "0.9", "weekly")', self.src)
        self.assertIn('("/map", "0.7", "daily")', self.src)

    def test_seo_and_faq(self):
        self.assertIn("Trust Layer Mechanism in AI Agents", self.src)
        self.assertIn("FAQPage", self.src)
        self.assertIn("Who verifies the verifier?", self.src)

    def test_honest_limits_no_crypto(self):
        self.assertIn("no self-verification, ever", self.src)
        self.assertIn("not end-to-end encrypted", self.src)
        self.assertIn("no tokens or crypto", self.src)


if __name__ == "__main__":
    unittest.main()
