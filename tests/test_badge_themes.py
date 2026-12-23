"""Issue #10: ?theme=dark|light on /badge/{agent_id}.svg."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "passport"))
sys.path.insert(0, os.path.join(ROOT, "server"))
from rest import VAPApplication


class BadgeThemeTest(unittest.TestCase):
    def setUp(self):
        self.app = VAPApplication()

    def badge(self, query):
        return self.app.dispatch("GET", "/badge/agent.hermes.svg", query, {})

    def test_default_unchanged_dark(self):
        status, body = self.badge({})
        self.assertEqual(status, 200)
        self.assertEqual(body["content_type"], "image/svg+xml")
        # Original colours, exactly as before themes existed.
        self.assertIn('fill="#2b3a55"', body["svg"])
        self.assertIn('fill="#1f8a4c"', body["svg"])
        self.assertIn('fill="#fff"', body["svg"])
        self.assertEqual(body["theme"], "dark")
        # Golden string: the exact pre-theme SVG formula.
        value = f"{body['level']} · {body['score']:.1f}"
        width = 120 + len(value) * 7
        expected = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
            f'height="28" role="img" aria-label="Agent Passport {value}">'
            f'<rect width="110" height="28" fill="#2b3a55"/>'
            f'<rect x="110" width="{width-110}" height="28" fill="#1f8a4c"/>'
            f'<text x="55" y="18" fill="#fff" font-family="sans-serif" '
            f'font-size="12" text-anchor="middle">Agent Passport</text>'
            f'<text x="{110 + (width-110)//2}" y="18" fill="#fff" '
            f'font-family="sans-serif" font-size="12" '
            f'text-anchor="middle">{value}</text></svg>')
        self.assertEqual(body["svg"], expected)

    def test_explicit_dark_matches_default(self):
        _, default = self.badge({})
        status, dark = self.badge({"theme": ["dark"]})
        self.assertEqual(status, 200)
        self.assertEqual(dark["svg"], default["svg"])

    def test_light_theme_renders(self):
        status, body = self.badge({"theme": ["light"]})
        self.assertEqual(status, 200)
        self.assertEqual(body["theme"], "light")
        self.assertIn('fill="#eef2f7"', body["svg"])
        self.assertIn('fill="#cdeedd"', body["svg"])
        self.assertIn('fill="#1f2937"', body["svg"])
        self.assertNotIn('fill="#2b3a55"', body["svg"])
        # Same score/level text as the dark badge.
        _, dark = self.badge({})
        self.assertEqual(body["score"], dark["score"])
        self.assertEqual(body["level"], dark["level"])
        self.assertIn("Agent Passport", body["svg"])

    def test_light_theme_on_passports_route(self):
        status, body = self.app.dispatch(
            "GET", "/v1/passports/agent.hermes/badge.svg",
            {"theme": ["light"]}, {})
        self.assertEqual(status, 200)
        self.assertIn('fill="#eef2f7"', body["svg"])

    def test_invalid_theme_rejected(self):
        status, body = self.badge({"theme": ["neon"]})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_theme")


if __name__ == "__main__":
    unittest.main()
