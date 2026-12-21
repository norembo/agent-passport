import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "passport"))
sys.path.insert(0, os.path.join(ROOT, "server"))
from passport import (Ledger, create_passport, promoted_trust_level,
                      rotate_passport_key, revoke_passport_key,
                      validate_passport)
from rest import VAPApplication

def bootstrap_auth(weights):
    """F-04: operator-signed bootstrap authorization for tests."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from passport import sign_bootstrap_authorization
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    auth = sign_bootstrap_authorization(
        priv, "operator.test", weights,
        issued_at="2026-01-01T00:00:00Z", expires_at="2027-01-01T00:00:00Z")
    return {"bootstrap_authorization": auth,
            "trusted_operator_public_keys": {"operator.test": pub}}


class PassportProductTests(unittest.TestCase):
    def test_trust_promotion_uses_verified_work_and_distinct_verifiers(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z", allow_unauthenticated_writes=True)
        for i in range(5):
            ledger.append_outcome(f"verified-{i}", "agent.worker",
                                  "agent.judge1" if i % 2 else "agent.judge2",
                                  "translate", "verified", complexity=2,
                                  timestamp="2026-12-20T01:00:00Z")
        passports = {"agent.judge1": {"trust_level": "trusted"},
                     "agent.judge2": {"trust_level": "trusted"}}
        self.assertEqual(promoted_trust_level(
            ledger.entries, "agent.worker", passports,
            now="2026-12-20T02:00:00Z",
            bootstrap_weights={"agent.judge1": 1.0, "agent.judge2": 1.0},
            **bootstrap_auth({"agent.judge1": 1.0,
                              "agent.judge2": 1.0})),
            "verified")

    def test_key_rotation_retains_old_key_and_revocation(self):
        p = create_passport("agent.rotate", "Rotate", "Test", ["check"],
                            public_key="PUBLIC-1", key_algorithm="ed25519")
        rotate_passport_key(p, "key-2", "PUBLIC-2", created_at="2026-12-20T01:00:00Z")
        self.assertEqual(len(p["key_history"]), 2)
        self.assertEqual(p["key_history"][0]["status"], "rotated")
        self.assertEqual(validate_passport(p), [])
        revoke_passport_key(p, "legacy")
        self.assertEqual(p["public_key"]["key"], "PUBLIC-2")
        self.assertIsNone(next(k for k in p["key_history"] if k["key_id"] == "legacy").get("active"))

    def test_passport_api_includes_reputation(self):
        app = VAPApplication()
        status, body = app.dispatch("GET", "/v1/passports/agent.hermes", {}, {})
        self.assertEqual(status, 200)
        self.assertIn("reputation", body["passport"])
        self.assertIn("trust_level_calculated", body["passport"])

    def test_cli_create_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            passport = os.path.join(d, "agent.json")
            key = os.path.join(d, "key.pem")
            subprocess.run([sys.executable, "passport/cli.py", "create", "agent.cli",
                            "--name", "CLI", "--provider", "Test", "--capability", "check",
                            "--output", passport, "--key-output", key],
                           cwd=ROOT, check=True, capture_output=True, text=True)
            out = subprocess.run([sys.executable, "passport/cli.py", "verify", passport],
                                 cwd=ROOT, check=True, capture_output=True, text=True)
            self.assertTrue(json.loads(out.stdout)["valid"])
            self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
