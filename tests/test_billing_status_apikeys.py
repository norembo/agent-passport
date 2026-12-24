import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, 'passport')); sys.path.insert(0, os.path.join(ROOT, 'server'))
from rest import VAPApplication

class BillingStatusApiKeysTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop("STRIPE_CHECKOUT_URL_PRO", None)
        self.app = VAPApplication(); self.app.admin_token = "test-admin"
    def test_status(self):
        s,b = self.app.dispatch("GET","/status",{},{})
        self.assertEqual(s,200); self.assertIn("Status",b["html"])
        s,b = self.app.dispatch("GET","/v1/status",{},{})
        self.assertEqual(s,200); self.assertTrue(b["chain_valid"])
        self.assertEqual(b["billing"],"placeholder_not_configured")
    def test_billing_checkout_gone(self):
        # Public line: nothing is for sale today; checkout is 410 Gone.
        s,b = self.app.dispatch("POST","/v1/billing/checkout",{},{"plan":"pro"})
        self.assertEqual(s,410); self.assertEqual(b["error"],"gone")
        s,b = self.app.dispatch("POST","/v1/billing/checkout",{},{"plan":"x"})
        self.assertEqual(s,410); self.assertEqual(b["error"],"gone")
    def test_api_key_hashed_and_rate_limited(self):
        s,b = self.app.dispatch("POST","/v1/api-keys",{},{"plan":"pro","rate_per_minute":2},
                                {"Authorization":"Bearer test-admin"})
        self.assertEqual(s,201); key=b["api_key"]; self.assertTrue(key.startswith("ap_live_"))
        # plaintext must not be stored
        rows=self.app.store._conn.execute("SELECT key_hash FROM api_keys").fetchall()
        self.assertNotIn(key,[r[0] for r in rows]); self.assertEqual(len(rows[0][0]),64)
        for _ in range(2):
            s,b=self.app.dispatch("GET","/v1/api-keys/me",{},{},{"X-API-Key":key})
            self.assertEqual(s,200); self.assertEqual(b["plan"],"pro")
        s,b=self.app.dispatch("GET","/v1/api-keys/me",{},{},{"X-API-Key":key})
        self.assertEqual(s,429)
        s,b=self.app.dispatch("GET","/v1/api-keys/me",{},{},{"X-API-Key":"ap_live_wrong"})
        self.assertEqual(s,401)
    def test_api_key_requires_admin(self):
        s,b=self.app.dispatch("POST","/v1/api-keys",{},{"plan":"pro"},{})
        self.assertEqual(s,403)
        self.app.admin_token=None
        s,b=self.app.dispatch("POST","/v1/api-keys",{},{"plan":"pro"},
                              {"Authorization":"Bearer test-admin"})
        self.assertEqual(s,503)
if __name__=="__main__": unittest.main()
