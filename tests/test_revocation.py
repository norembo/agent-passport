import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "passport"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from revocation import RevocationLedger

def keys():
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub

class RevocationTest(unittest.TestCase):
    def test_revoke_and_check(self):
        priv, pub = keys()
        led = RevocationLedger()
        led.revoke("agent.bad", "agent.jonas", "compromised", priv)
        self.assertTrue(led.is_revoked("agent.bad"))
        self.assertFalse(led.is_revoked("agent.good"))
        self.assertEqual(led.verify_chain({"agent.jonas": pub}), [])
    def test_duplicate_rejected(self):
        priv, _ = keys()
        led = RevocationLedger()
        led.revoke("agent.bad", "agent.jonas", "x", priv)
        with self.assertRaises(ValueError):
            led.revoke("agent.bad", "agent.jonas", "again", priv)
    def test_tamper_detected(self):
        priv, pub = keys()
        led = RevocationLedger()
        led.revoke("agent.bad", "agent.jonas", "x", priv)
        led.entries[0]["reason"] = "edited"
        self.assertTrue(led.verify_chain({"agent.jonas": pub}))
    def test_chain_links(self):
        priv, pub = keys()
        led = RevocationLedger()
        led.revoke("agent.a", "agent.jonas", "x", priv)
        led.revoke("agent.b", "agent.jonas", "y", priv)
        self.assertEqual(led.entries[1]["prev_hash"], led.entries[0]["hash"])
        self.assertEqual(led.verify_chain({"agent.jonas": pub}), [])
    def test_jsonl_roundtrip(self):
        priv, _ = keys()
        led = RevocationLedger()
        led.revoke("agent.a", "agent.jonas", "x", priv)
        led2 = RevocationLedger.from_jsonl(led.to_jsonl())
        self.assertTrue(led2.is_revoked("agent.a"))
        self.assertEqual(led2.verify_chain(), [])

if __name__ == "__main__":
    unittest.main()
