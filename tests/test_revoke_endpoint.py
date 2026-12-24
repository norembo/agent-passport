import base64, hashlib, json, os, sys, tempfile, unittest
from datetime import datetime, timezone, timedelta
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "passport"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from rest import VAPApplication

def make_entry(priv, agent_id, authority, prev_hash=None, ts=None):
    entry = {"type": "passport.revoke", "agent_id": agent_id, "authority": authority,
             "reason": "compromised",
             "timestamp": ts or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
             "prev_hash": prev_hash}
    body = {k: v for k, v in entry.items() if k not in ("hash", "signature")}
    entry["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    signed = {k: v for k, v in entry.items() if k != "signature"}
    entry["signature"] = {"algorithm": "ed25519",
        "value": base64.b64encode(priv.sign(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode())).decode()}
    return entry

class RevokeEndpointTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.passports = os.path.join(self.tmp.name, "passports"); os.makedirs(self.passports)
        self.rev = os.path.join(self.tmp.name, "revocations.jsonl")
        self.priv = Ed25519PrivateKey.generate()
        pub = self.priv.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        with open(os.path.join(self.passports, "agent.bad.json"), "w") as f:
            json.dump({"agent_id": "agent.bad", "public_key": {"algorithm": "ed25519", "key": pub}}, f)
        os.environ["VELORA_PASSPORTS_PATH"] = self.passports
        os.environ["VELORA_REVOCATIONS_PATH"] = self.rev
        os.environ.pop("VELORA_REVOCATION_AUTHORITIES", None)
        self.app = VAPApplication(require_signatures=False)

    def tearDown(self):
        self.app.close(); self.tmp.cleanup()
        for k in ("VELORA_PASSPORTS_PATH", "VELORA_REVOCATIONS_PATH"):
            os.environ.pop(k, None)

    def test_self_revoke_ok_and_listed(self):
        code, r = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": make_entry(self.priv, "agent.bad", "agent.bad")})
        self.assertEqual(code, 201, r)
        code, r = self.app.dispatch("GET", "/v1/revocations", {}, {})
        self.assertEqual((code, r["count"]), (200, 1))

    def test_duplicate_409(self):
        e = make_entry(self.priv, "agent.bad", "agent.bad")
        self.app.dispatch("POST", "/v1/revoke", {}, {"entry": e})
        code, _ = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": make_entry(self.priv, "agent.bad", "agent.bad", prev_hash=e["hash"])})
        self.assertEqual(code, 409)

    def test_other_authority_forbidden(self):
        code, r = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": make_entry(self.priv, "agent.victim", "agent.bad")})
        self.assertEqual(code, 403, r)

    def test_bad_signature_forbidden(self):
        e = make_entry(Ed25519PrivateKey.generate(), "agent.bad", "agent.bad")
        code, _ = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": e})
        self.assertEqual(code, 403)
        self.assertFalse(os.path.exists(self.rev))

    def test_stale_timestamp_rejected(self):
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        code, _ = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": make_entry(self.priv, "agent.bad", "agent.bad", ts=old)})
        self.assertEqual(code, 400)

    def test_prev_hash_mismatch_409(self):
        code, _ = self.app.dispatch("POST", "/v1/revoke", {}, {"entry": make_entry(self.priv, "agent.bad", "agent.bad", prev_hash="deadbeef")})
        self.assertEqual(code, 409)

    def test_network_no_insurance(self):
        # Public line: insurance vertical removed from /network.
        code, r = self.app.dispatch("GET", "/network", {}, {})
        self.assertEqual(code, 200)
        self.assertNotIn("agent-passport-insurance", r["html"])

if __name__ == "__main__":
    unittest.main()
