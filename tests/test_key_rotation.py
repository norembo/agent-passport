import base64
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import (AGENT_ID_RE as PASSPORT_AGENT_ID_RE, Ledger,
                      analyze_collusion, create_passport, open_dispute,
                      parse_ed25519_public_key, passport_key,
                      promoted_trust_level, reputation,
                      resolve_dispute, revoke_passport_key,
                      rotate_passport_key, slash_verifier,
                      validate_passport)

sys.path.insert(0, str(ROOT / "sdk" / "python"))
from vap import (AGENT_ID_RE as VAP_AGENT_ID_RE, Bus, Registry, make, sign,
                 sign_ed25519, validate, validate_agent,
                 verify_ed25519, verify_signature)
from vap import parse_ed25519_public_key as vap_parse_ed25519_public_key

# Deterministic real Ed25519 key material: prime-order points, as
# both parsers now require (arbitrary 32 bytes are almost always
# off-curve or mixed-order and are rejected). OLD/KEY2/KEY3 are the
# RFC 8032 section 7.1 test-vector public keys (TEST 1/2/3);
# OTHER_RAW is the public key for seed sha256(b"other-key").
# OLD_RAW's standard base64 contains "/" and its base64url form
# contains "_", i.e. the encodings genuinely differ as text.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
OLD_RAW = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
KEY2_RAW = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
KEY3_RAW = bytes.fromhex(
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
OTHER_RAW = bytes.fromhex(
    "012ebb9f837c27f09c0ea0560a73ce0ca97535f7627fd1da897fd282027f9878")


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii")


def der_b64(raw):
    return b64(SPKI_PREFIX + raw)


def der_b64url(raw):
    return b64url(SPKI_PREFIX + raw)


def pem(raw):
    return ("-----BEGIN PUBLIC KEY-----\n" + der_b64(raw)
            + "\n-----END PUBLIC KEY-----\n")


OLD_PEM = pem(OLD_RAW)
KEY2_PEM = pem(KEY2_RAW)
KEY3_PEM = pem(KEY3_RAW)
# Small-order / non-canonical point encodings both parsers must
# reject. The x-sign bit is the top bit of the last byte and is
# masked out of y, so y in {0, 1, p-1} must be rejected with the
# sign bit clear AND set (y=0/1 sign=1 are the zero/identity
# sign variants; y=p-1 is small-order with either sign).
ZERO_RAW = bytes(32)                                        # y=0, sign=0
ZERO_SIGN_RAW = bytes(31) + b"\x80"                         # y=0, sign=1
IDENTITY_RAW = b"\x01" + bytes(31)                          # y=1, sign=0
IDENTITY_SIGN_RAW = b"\x01" + bytes(30) + b"\x80"           # y=1, sign=1
P_MINUS_1_RAW = bytes([0xEC] + [0xFF] * 30 + [0x7F])        # y=p-1, sign=0
P_MINUS_1_SIGN_RAW = bytes([0xEC] + [0xFF] * 31)            # y=p-1, sign=1
SMALL_ORDER_RAWS = (ZERO_RAW, ZERO_SIGN_RAW, IDENTITY_RAW,
                    IDENTITY_SIGN_RAW, P_MINUS_1_RAW,
                    P_MINUS_1_SIGN_RAW)
NONCANONICAL_Y_RAW = bytes([0xED] + [0xFF] * 30 + [0x7F])  # y == p
NONCANONICAL_Y_SIGN_RAW = bytes([0xED] + [0xFF] * 31)       # y == p, sign set
# On-curve but not prime-order, and off-curve points: the prime-order
# check (relay validate_public_key parity) must reject all of these.
ORDER8_RAWS = (
    # The order-8 points, both x-sign variants of each y.
    bytes.fromhex(
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex(
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    bytes.fromhex(
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex(
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
)
# Mixed-order: RFC 8032 TEST 1 point plus the order-2 torsion point
# (0, -1). On-curve, [8]P != identity, but [L]P != identity.
MIXED_ORDER_RAW = bytes.fromhex(
    "16a567fe7d4ef5482ab4012c369bf8c5f11e8d0c2559dcda50fde59708f8aee5")
OFF_CURVE_RAWS = (
    b"\x02" + bytes(31),                      # y=2: no curve point
    bytes([0xEB] + [0xFF] * 30 + [0x7F]),     # y=p-2: no curve point
    # Arbitrary bytes (the old sha256(b"key-2") test key): off-curve.
    bytes.fromhex(
        "7c36b0a9dedde119c75165957c6c9c187e65df1ee5db87c4c58ad503ad88cbe3"),
)
NON_PRIME_ORDER_RAWS = ORDER8_RAWS + (MIXED_ORDER_RAW,) + OFF_CURVE_RAWS


def fresh_passport():
    p = create_passport("agent.test", "Test", "test", ["check"],
                        public_key=OLD_PEM, key_algorithm="ed25519")
    p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                         "key": OLD_PEM, "status": "active",
                         "created_at": p["created_at"]}]
    return p


def agent_dict(public_key):
    return {"id": "agent.test", "name": "Test", "version": "1.0.0",
            "capabilities": ["check"], "protocol_versions": ["1.0"],
            "public_key": public_key}


class KeyRotationTest(unittest.TestCase):
    def test_rotate_preserves_reputation_and_ledger_event(self):
        p = fresh_passport()
        ledger = Ledger.genesis()
        ledger.append_outcome("task-1", "agent.test", "agent.other",
                              "check", "verified", complexity=3, quality=0.9)
        before = reputation(ledger.entries, "agent.test", {"agent.test": p})
        # New key supplied as raw base64; stored canonically as PEM.
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        ledger.append_key_event("key.rotate", "agent.test", "key-1", "key-2")
        after = reputation(ledger.entries, "agent.test", {"agent.test": p})
        self.assertEqual(before["score"], after["score"])
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        self.assertEqual(ledger.verify_chain(), [])

    def test_revoke(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        self.assertEqual(p["key_history"][0]["status"], "revoked")
        self.assertEqual(p["public_key"]["algorithm"], "none")

    # --- issue #9 edge cases -------------------------------------------

    def test_rotate_twice_only_latest_active(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        rotate_passport_key(p, "key-3", b64url(KEY3_RAW))
        statuses = {k["key_id"]: k["status"] for k in p["key_history"]}
        self.assertEqual(statuses, {"key-1": "rotated", "key-2": "rotated",
                                    "key-3": "active"})
        self.assertEqual(p["public_key"]["key"], KEY3_PEM)
        self.assertEqual(passport_key(p), KEY3_PEM)
        self.assertEqual(validate_passport(p), [])

    def test_revoke_rotated_key_keeps_current_active(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        revoke_passport_key(p, "key-1")
        statuses = {k["key_id"]: k["status"] for k in p["key_history"]}
        self.assertEqual(statuses, {"key-1": "revoked", "key-2": "active"})
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        self.assertEqual(validate_passport(p), [])

    def test_historical_signature_verifies_after_rotation(self):
        p = fresh_passport()
        msg = sign(make("message.send", "agent.test", "agent.other"),
                   OLD_PEM)
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        # Old key is no longer usable for new actions...
        self.assertIsNone(passport_key(p, "key-1"))
        # ...but explicitly historical lookup still verifies old signatures.
        historical = passport_key(p, "key-1", historical=True)
        self.assertEqual(historical, OLD_PEM)
        self.assertTrue(verify_signature(msg, historical))
        self.assertFalse(verify_signature(msg, passport_key(p)))

    def test_revoked_key_rejected_for_new_actions(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        self.assertIsNone(passport_key(p, "key-1"))
        self.assertIsNone(passport_key(p))
        # Historical verification of pre-revocation signatures still works.
        self.assertEqual(passport_key(p, "key-1", historical=True), OLD_PEM)

    def test_revoke_active_does_not_fall_back_to_rotated(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        revoke_passport_key(p, "key-2")
        self.assertEqual(p["public_key"]["algorithm"], "none")
        self.assertIsNone(passport_key(p))

    def test_rotate_after_revoke_recovers_with_new_key(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        self.assertEqual(validate_passport(p), [])

    def test_duplicate_key_id_rejected_without_mutation(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", b64(KEY3_RAW))
        self.assertEqual(p, before)

    def test_revoked_key_cannot_be_reactivated(self):
        p = fresh_passport()
        revoke_passport_key(p, "key-1")
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", OLD_PEM)
        # ...in any other encoding either.
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", b64(OLD_RAW))

    def test_validate_rejects_duplicate_key_ids(self):
        p = fresh_passport()
        p["key_history"].append({"key_id": "key-1", "algorithm": "ed25519",
                                 "key": pem(OTHER_RAW), "status": "rotated",
                                 "created_at": p["created_at"]})
        self.assertTrue(any("unikalūs" in e for e in validate_passport(p)))

    def test_rotated_key_material_cannot_be_reactivated(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", OLD_PEM)
        # Whitespace around the same PEM is the same material.
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", "  " + OLD_PEM + "\n")
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)

    def test_failed_rotation_does_not_mutate(self):
        # Keyless history: rotation auto-appends a "legacy" entry, so
        # key_id="legacy" must fail without leaving duplicates behind.
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=OLD_PEM, key_algorithm="ed25519")
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "legacy", b64(KEY2_RAW))
        self.assertNotIn("key_history", p)
        self.assertEqual(p["public_key"]["key"], OLD_PEM)

    def test_historical_ed25519_signature_after_rotation(self):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey)
        except ImportError:
            self.skipTest("cryptography not installed")
        private = Ed25519PrivateKey.generate()
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=public_pem, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
                             "key": public_pem, "status": "active",
                             "created_at": p["created_at"]}]
        signature = private.sign(b"historical message")
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        historical = passport_key(p, "key-1", historical=True)
        key = serialization.load_pem_public_key(historical.encode())
        self.assertIsInstance(key, Ed25519PublicKey)
        key.verify(signature, b"historical message")  # raises if invalid
        self.assertIsNone(passport_key(p, "key-1"))

    def test_revoke_unknown_key_raises(self):
        p = fresh_passport()
        with self.assertRaises(ValueError):
            revoke_passport_key(p, "key-nope")

    def test_revoke_drops_top_level_alternate_material(self):
        # publicKey/pem/x left behind would keep naming a current
        # key through the passport_key fallback after revocation.
        p = fresh_passport()
        p["publicKey"] = b64(OLD_RAW)
        p["pem"] = OLD_PEM
        p["x"] = b64url(OLD_RAW)
        revoke_passport_key(p, "key-1")
        for name in ("publicKey", "pem", "x"):
            self.assertNotIn(name, p)
        self.assertEqual(p["public_key"],
                         {"algorithm": "none", "key": None})
        self.assertIsNone(passport_key(p))
        # Also when another key stays active: the alternate fields
        # named the revoked key, the active public_key remains.
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        p["publicKey"] = b64(OLD_RAW)
        p["pem"] = OLD_PEM
        p["x"] = b64url(OLD_RAW)
        revoke_passport_key(p, "key-1")
        for name in ("publicKey", "pem", "x"):
            self.assertNotIn(name, p)
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        self.assertEqual(passport_key(p), KEY2_PEM)

    def test_revoke_malformed_history_no_partial_mutation(self):
        # Non-dict history entries (and a non-list history) raise
        # ValueError; an entry matched before the malformed one
        # must not stay half-revoked, and alternate fields /
        # public_key stay untouched.
        for history in (
                [{"key_id": "key-1", "algorithm": "ed25519",
                  "key": OLD_PEM, "status": "active"}, "junk-entry"],
                [{"key_id": "key-1", "algorithm": "ed25519",
                  "key": OLD_PEM, "status": "active"}, 12345],
                [{"key_id": "key-1", "algorithm": "ed25519",
                  "key": OLD_PEM, "status": "active"}, None],
                "not-a-list",
                {"key_id": "key-1"}):
            with self.subTest(history=repr(history)[:50]):
                p = fresh_passport()
                p["key_history"] = copy.deepcopy(history)
                p["publicKey"] = b64(OLD_RAW)
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    revoke_passport_key(p, "key-1")
                self.assertEqual(p, before)
        # Unknown key_id likewise mutates nothing.
        p = fresh_passport()
        p["x"] = b64url(OLD_RAW)
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            revoke_passport_key(p, "key-nope")
        self.assertEqual(p, before)

    # --- Hermes HIGH: canonical encoding / malformed keys --------------

    def test_parser_all_encodings_same_raw(self):
        for encoded in (OLD_PEM, b64(OLD_RAW), b64(OLD_RAW).rstrip("="),
                        b64url(OLD_RAW), b64url(OLD_RAW).rstrip("="),
                        der_b64(OLD_RAW), der_b64(OLD_RAW).rstrip("="),
                        der_b64url(OLD_RAW), der_b64url(OLD_RAW).rstrip("=")):
            with self.subTest(encoded=encoded[:24]):
                self.assertEqual(parse_ed25519_public_key(encoded), OLD_RAW)

    def test_old_pem_rejected_as_raw_base64_after_rotation(self):
        # The exact Hermes finding: PEM rotated out, raw-base64 back in.
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(OLD_RAW))
        self.assertEqual(p, before)

    def test_old_key_rejected_in_every_encoding(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        for encoded in (b64url(OLD_RAW), b64url(OLD_RAW).rstrip("="),
                        der_b64(OLD_RAW), der_b64url(OLD_RAW),
                        b64(OLD_RAW).rstrip("=")):
            with self.subTest(encoded=encoded[:24]):
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", encoded)
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)

    def test_current_key_cannot_be_rotated_to_itself_reencoded(self):
        p = fresh_passport()
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-2", der_b64url(OLD_RAW))

    def test_malformed_rotation_rejected_without_mutation(self):
        wrong_der = bytearray(SPKI_PREFIX + KEY2_RAW)
        wrong_der[8] ^= 0xFF  # corrupt the algorithm OID
        # Non-canonical trailing bits: same decoded bytes, junk low bits.
        alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "abcdefghijklmnopqrstuvwxyz0123456789+/")
        core = b64(KEY2_RAW).rstrip("=")
        noncanonical = core[:-1] + alphabet[alphabet.index(core[-1]) + 1] + "="
        malformed = [
            "not-a-key", "", None, 123, b64(KEY2_RAW).encode(),
            "abc-_!!!",                       # base64url-ish junk
            b64(bytes(wrong_der)),            # DER, wrong algorithm
            der_b64url(KEY2_RAW)[:-4] + "####",
            "-----BEGIN PRIVATE KEY-----\n" + der_b64(KEY2_RAW)
            + "\n-----END PRIVATE KEY-----\n",
            KEY2_PEM + "trailing-junk",
            "junk" + KEY2_PEM,
            b64(KEY2_RAW[:31]),               # too short
            b64(KEY2_RAW + b"\x00"),          # too long
            b64(KEY2_RAW) + "===",            # excess padding
            noncanonical,                     # non-canonical trailing bits
            b64(OLD_RAW)[:10] + "-" + b64(OLD_RAW)[11:],  # mixed alphabets
            " " + b64(KEY2_RAW)[:20] + " " + b64(KEY2_RAW)[20:],  # inner space
        ]
        for bad in malformed:
            with self.subTest(bad=repr(bad)[:40]):
                p = fresh_passport()
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-2", bad)
                self.assertEqual(p, before)

    def test_valid_base64url_and_der_new_key_stored_canonical_pem(self):
        for encoded in (b64url(KEY2_RAW), b64url(KEY2_RAW).rstrip("="),
                        der_b64(KEY2_RAW), der_b64url(KEY2_RAW)):
            with self.subTest(encoded=encoded[:24]):
                p = fresh_passport()
                rotate_passport_key(p, "key-2", encoded)
                self.assertEqual(p["public_key"],
                                 {"algorithm": "ed25519", "key": KEY2_PEM})
                active = [k for k in p["key_history"]
                          if k["status"] == "active"]
                self.assertEqual(active[0]["key"], KEY2_PEM)
                self.assertEqual(validate_passport(p), [])

    def test_create_passport_rejects_malformed_ed25519(self):
        with self.assertRaises(ValueError):
            create_passport("agent.test", "Test", "test", ["check"],
                            public_key="not-a-key", key_algorithm="ed25519")

    def test_validate_flags_malformed_public_and_history(self):
        p = fresh_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": "not-a-key"}
        self.assertTrue(any("public_key.key" in e
                            for e in validate_passport(p)))
        p = fresh_passport()
        p["key_history"][0]["key"] = "not-a-key"
        self.assertTrue(any("key_history[key-1]" in e
                            for e in validate_passport(p)))

    def test_validate_flags_duplicate_material_different_encoding(self):
        p = fresh_passport()
        p["key_history"].append({"key_id": "key-0", "algorithm": "ed25519",
                                 "key": b64url(OLD_RAW), "status": "rotated",
                                 "created_at": p["created_at"]})
        self.assertTrue(any("dubliuojama" in e
                            for e in validate_passport(p)))

    def test_validate_active_match_by_raw_not_text(self):
        p = fresh_passport()
        p["key_history"][0]["key"] = der_b64url(OLD_RAW)
        self.assertEqual(validate_passport(p), [])
        p["key_history"][0]["key"] = b64(KEY2_RAW)
        self.assertTrue(any("sutapti" in e for e in validate_passport(p)))

    def test_recovery_rotation_from_malformed_current_key(self):
        # Pre-strict-validation passport: current+history key is junk.
        # Rotation to a valid key is the recovery path and must work,
        # while validate keeps flagging the malformed historical entry.
        p = fresh_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": "not-a-key"}
        p["key_history"][0]["key"] = "not-a-key"
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        errors = validate_passport(p)
        self.assertTrue(any("key_history[key-1]" in e for e in errors))
        self.assertFalse(any("public_key" in e for e in errors))

    def test_recovery_still_rejects_parseable_historical_key(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        # Simulate a later malformed active key; OLD is rotated history.
        p["public_key"] = {"algorithm": "ed25519", "key": "not-a-key"}
        for entry in p["key_history"]:
            if entry["key_id"] == "key-2":
                entry["key"] = "not-a-key"
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64url(OLD_RAW))
        self.assertEqual(p, before)
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p["public_key"]["key"], KEY3_PEM)

    # --- independent-audit FAIL: algorithm mislabel --------------------

    def test_relabeled_rotated_history_still_counts_as_ed25519(self):
        p = fresh_passport()
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        # Relabel the rotated OLD entry hmac-sha256: the PEM material
        # must still be recognised — validate flags the mislabel and
        # rotating back to OLD is re-use, in any encoding.
        p["key_history"][0]["algorithm"] = "hmac-sha256"
        self.assertTrue(validate_passport(p))
        before = copy.deepcopy(p)
        for encoded in (OLD_PEM, b64(OLD_RAW), b64url(OLD_RAW)):
            with self.subTest(encoded=encoded[:24]):
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", encoded)
                self.assertEqual(p, before)
        # Rotating away to a fresh key is still allowed (recovery);
        # validate keeps flagging the mislabeled historical entry.
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p["public_key"]["key"], KEY3_PEM)
        self.assertTrue(validate_passport(p))

    def test_duplicate_material_under_hmac_label_flagged(self):
        p = fresh_passport()
        p["key_history"].append({"key_id": "key-0",
                                 "algorithm": "hmac-sha256",
                                 "key": OLD_PEM, "status": "rotated",
                                 "created_at": p["created_at"]})
        errors = validate_passport(p)
        self.assertTrue(any("dubliuojama" in e for e in errors))

    def test_active_hmac_entry_with_different_key_flagged(self):
        # Active entry labeled hmac holding a different (non-Ed25519-
        # parseable) secret than the ed25519 public_key: algorithm
        # and key both mismatch the active entry.
        p = fresh_passport()
        p["key_history"][0]["algorithm"] = "hmac-sha256"
        p["key_history"][0]["key"] = "legacy-secret-not-a-key!"
        self.assertTrue(any("sutapti" in e
                            for e in validate_passport(p)))
        # Same label mismatch with Ed25519 material in the entry.
        p = fresh_passport()
        p["key_history"][0]["algorithm"] = "hmac-sha256"
        p["key_history"][0]["key"] = KEY2_PEM
        self.assertTrue(validate_passport(p))

    def test_legacy_hmac_passport_validates_and_rotates_away(self):
        # True legacy HMAC: secret does not parse as Ed25519, active
        # entry algorithm and key match public_key exactly.
        secret = "legacy-secret-not-a-key!"
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=secret,
                            key_algorithm="hmac-sha256")
        p["key_history"] = [{"key_id": "key-1",
                             "algorithm": "hmac-sha256", "key": secret,
                             "status": "active",
                             "created_at": p["created_at"]}]
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        self.assertEqual(p["public_key"]["key"], KEY2_PEM)
        self.assertEqual(validate_passport(p), [])

    def test_nonparseable_hmac_history_does_not_block_rotation(self):
        p = fresh_passport()
        p["key_history"].insert(
            0, {"key_id": "key-0", "algorithm": "hmac-sha256",
                "key": "legacy-secret-not-a-key!", "status": "rotated",
                "created_at": p["created_at"]})
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-2", b64(KEY2_RAW))
        self.assertEqual(validate_passport(p), [])

    # --- independent-audit FAIL: unhashable key_id ---------------------

    def test_unhashable_key_id_returns_errors_not_typeerror(self):
        for bad_id in (["key-1"], {"id": "key-1"}):
            with self.subTest(bad_id=repr(bad_id)):
                p = fresh_passport()
                p["key_history"][0]["key_id"] = bad_id
                errors = validate_passport(p)  # must not raise
                self.assertTrue(any("key_id" in e for e in errors))
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-2", b64(KEY2_RAW))
                self.assertEqual(p, before)  # no mutation

    # --- independent-audit FAIL: small-order / non-canonical y ---------

    def test_small_order_and_noncanonical_y_rejected(self):
        # y in {0, 1, p-1} with either sign bit, plus y == p with
        # either sign bit: both parsers, every encoding, and the
        # passport rotate/validate paths built on the parser.
        for raw in (*SMALL_ORDER_RAWS, NONCANONICAL_Y_RAW,
                    NONCANONICAL_Y_SIGN_RAW):
            for encoded in (b64(raw), b64url(raw), der_b64(raw),
                            pem(raw)):
                with self.subTest(raw=raw.hex(),
                                  encoded=encoded[:24]):
                    with self.assertRaises(ValueError):
                        parse_ed25519_public_key(encoded)
                    with self.assertRaises(ValueError):
                        vap_parse_ed25519_public_key(encoded)
            p = fresh_passport()
            before = copy.deepcopy(p)
            with self.assertRaises(ValueError):
                rotate_passport_key(p, "key-2", b64(raw))
            self.assertEqual(p, before)
            p["public_key"] = {"algorithm": "ed25519", "key": pem(raw)}
            self.assertTrue(any("public_key.key" in e
                                for e in validate_passport(p)))
        # Boundaries just inside the rejected y set (y=2, y=p-2)
        # are off-curve and are rejected too — see the prime-order
        # test below; no encoding of a non-prime-order point parses.

    def test_non_prime_order_and_off_curve_rejected(self):
        # Audit must-fix: both parsers used to accept any y outside
        # {0, 1, p-1} below p, including order-8 points
        # (c7176a70...037a), mixed-order points and off-curve
        # encodings. Relay validate_public_key parity: on-curve
        # decode plus [8]P != identity and [L]P == identity.
        for raw in NON_PRIME_ORDER_RAWS:
            for encoded in (b64(raw), b64url(raw), der_b64(raw),
                            pem(raw)):
                with self.subTest(raw=raw.hex(),
                                  encoded=encoded[:24]):
                    with self.assertRaises(ValueError):
                        parse_ed25519_public_key(encoded)
                    with self.assertRaises(ValueError):
                        vap_parse_ed25519_public_key(encoded)
            # Passport rotate/validate and SDK registry paths too,
            # raw-bytes form included, without mutation.
            p = fresh_passport()
            before = copy.deepcopy(p)
            with self.assertRaises(ValueError):
                rotate_passport_key(p, "key-2", b64(raw))
            self.assertEqual(p, before)
            p["public_key"] = {"algorithm": "ed25519", "key": pem(raw)}
            self.assertTrue(any("public_key.key" in e
                                for e in validate_passport(p)))
            registry = Registry()
            with self.assertRaises(ValueError):
                registry.register(agent_dict(raw))
            self.assertNotIn("agent.test", registry.agents)
        # Real prime-order keys (RFC 8032 vectors) still parse in
        # both parsers, in every encoding.
        for raw in (OLD_RAW, KEY2_RAW, KEY3_RAW, OTHER_RAW):
            for encoded in (b64(raw), b64url(raw), der_b64(raw),
                            pem(raw)):
                with self.subTest(raw=raw.hex(),
                                  encoded=encoded[:24]):
                    self.assertEqual(
                        parse_ed25519_public_key(encoded), raw)
                    self.assertEqual(
                        vap_parse_ed25519_public_key(encoded), raw)


class PassportRetiredAlternateFieldTest(unittest.TestCase):
    # Audit must-fix #2: passport rotation ignored top-level
    # retired_keys and alternate public_key fields, so a retired /
    # revoked key hidden there could be rotated back in.

    def current_key2_passport(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=KEY2_PEM, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-2", "algorithm": "ed25519",
                             "key": KEY2_PEM, "status": "active",
                             "created_at": p["created_at"]}]
        return p

    def test_retired_keys_blocks_rotate_back(self):
        # Exact audit case: retired OLD, current NEW. That state is
        # valid (normal post-rotation), but rotating back to OLD —
        # in any encoding — is re-use.
        p = self.current_key2_passport()
        p["retired_keys"] = [OLD_PEM]
        self.assertEqual(validate_passport(p), [])
        before = copy.deepcopy(p)
        for encoded in (OLD_PEM, b64(OLD_RAW), b64url(OLD_RAW),
                        der_b64(OLD_RAW)):
            with self.subTest(encoded=encoded[:24]):
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", encoded)
                self.assertEqual(p, before)
        # Rotating away to a fresh key works and keeps retired_keys.
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p["public_key"]["key"], KEY3_PEM)
        self.assertEqual(p["retired_keys"], [OLD_PEM])
        self.assertEqual(validate_passport(p), [])

    def test_retired_keys_all_vap_shapes_block_reuse(self):
        shapes = [
            OLD_PEM,                                   # bare string
            {"key": OLD_PEM},                          # single dict
            {"public_key": b64url(OLD_RAW)},
            [{"public_key": OLD_PEM}],
            [{"key": OLD_PEM, "public_key": b64(OLD_RAW)}],  # same raw
            [{"algorithm": "hmac-sha256", "key": OLD_PEM}],
            [b64(OLD_RAW), {"public_key": pem(OTHER_RAW)}],
        ]
        for shape in shapes:
            with self.subTest(shape=repr(shape)[:40]):
                p = self.current_key2_passport()
                p["retired_keys"] = copy.deepcopy(shape)
                self.assertEqual(validate_passport(p), [])
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", OLD_PEM)
                self.assertEqual(p, before)

    def test_retired_current_key_is_validation_error(self):
        for retired in ([KEY2_PEM], [{"public_key": b64(KEY2_RAW)}],
                        b64url(KEY2_RAW)):
            with self.subTest(retired=repr(retired)[:40]):
                p = self.current_key2_passport()
                p["retired_keys"] = retired
                self.assertTrue(any("retired_keys" in e
                                    for e in validate_passport(p)))
        # Active history material in retired_keys counts even when
        # public_key itself carries no key.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "none", "key": None}
        p["retired_keys"] = [KEY2_PEM]
        self.assertTrue(any("retired_keys" in e
                            for e in validate_passport(p)))
        # Recovery: rotating away from a retired current key to a
        # fresh key is allowed and validates clean afterwards.
        p = self.current_key2_passport()
        p["retired_keys"] = [KEY2_PEM]
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p["public_key"]["key"], KEY3_PEM)
        self.assertEqual(validate_passport(p), [])

    def test_malformed_retired_containers_fail_closed(self):
        malformed = [
            {OLD_PEM}, (OLD_PEM,), [[OLD_PEM]],
            {"key-1": {"key": OLD_PEM}},          # dict of entries
            {"key": {"key": OLD_PEM}},            # nested dict
            {"key": [OLD_PEM]},                   # nested list
            {"algorithm": "ed25519"},             # no key at all
            {"key": KEY3_PEM, "public_key": OLD_PEM},  # conflict
            {"key": None}, [{"key": 123}], [123], [None],
            [{"key": OLD_PEM, "algorithm": 123}],
            [{"key": OLD_PEM, "status": ["retired"]}],
            12345, True, "", [""],
        ]
        for value in malformed:
            with self.subTest(value=repr(value)[:40]):
                p = self.current_key2_passport()
                p["retired_keys"] = value
                self.assertTrue(any("retired_keys" in e
                                    for e in validate_passport(p)))
                before = copy.deepcopy(p)
                # Neither the hidden key nor a fresh key may rotate
                # past a malformed container.
                for target in (OLD_PEM, b64(KEY3_RAW)):
                    with self.assertRaises(ValueError):
                        rotate_passport_key(p, "key-3", target)
                    self.assertEqual(p, before)

    def test_retired_empty_and_unparseable_shapes_ok(self):
        # vap parity: absent/None/empty retired_keys and
        # unparseable legacy material do not block rotating away.
        for retired in (None, [], ["legacy-secret-not-a-key!"]):
            with self.subTest(retired=repr(retired)):
                p = self.current_key2_passport()
                p["retired_keys"] = retired
                self.assertEqual(validate_passport(p), [])
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(p["public_key"]["key"], KEY3_PEM)

    def test_history_public_key_field_counts_as_material(self):
        # Revoked entry carrying OLD only under public_key.
        p = self.current_key2_passport()
        p["key_history"].insert(
            0, {"key_id": "key-1", "algorithm": "ed25519",
                "public_key": OLD_PEM, "status": "revoked",
                "created_at": p["created_at"]})
        self.assertEqual(validate_passport(p), [])
        self.assertEqual(passport_key(p, "key-1", historical=True),
                         OLD_PEM)
        self.assertIsNone(passport_key(p, "key-1"))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(OLD_RAW))
        self.assertEqual(p, before)
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(validate_passport(p), [])
        # key + public_key holding the same material in different
        # encodings is one key, not a conflict.
        p = self.current_key2_passport()
        p["key_history"].insert(
            0, {"key_id": "key-1", "algorithm": "ed25519",
                "key": OLD_PEM, "public_key": b64url(OLD_RAW),
                "status": "rotated", "created_at": p["created_at"]})
        self.assertEqual(validate_passport(p), [])
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", OLD_PEM)

    def test_history_conflicting_key_public_key_rejected(self):
        # Exact audit case: revoked entry hides OLD in public_key
        # beside a different key.
        entries = [
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": pem(OTHER_RAW), "public_key": OLD_PEM,
             "status": "revoked"},
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": OLD_PEM, "public_key": "not-a-key",
             "status": "revoked"},
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": "not-a-key", "public_key": OLD_PEM,
             "status": "revoked"},
        ]
        for entry in entries:
            with self.subTest(entry=repr(entry)[:40]):
                p = self.current_key2_passport()
                p["key_history"].insert(
                    0, {**entry, "created_at": p["created_at"]})
                self.assertTrue(any("conflict" in e
                                    for e in validate_passport(p)))
                before = copy.deepcopy(p)
                # Ambiguous entry fails closed for any target.
                for target in (OLD_PEM, b64(KEY3_RAW)):
                    with self.assertRaises(ValueError):
                        rotate_passport_key(p, "key-3", target)
                    self.assertEqual(p, before)
        # Conflict in the active entry is likewise an error.
        p = self.current_key2_passport()
        p["key_history"][0]["public_key"] = OLD_PEM
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))

    def test_history_duplicate_material_via_public_key_flagged(self):
        p = self.current_key2_passport()
        p["key_history"] = [
            {"key_id": "key-0", "algorithm": "ed25519",
             "public_key": OLD_PEM, "status": "rotated",
             "created_at": p["created_at"]},
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": b64(OLD_RAW), "status": "revoked",
             "created_at": p["created_at"]},
            *p["key_history"]]
        self.assertTrue(any("dubliuojama" in e
                            for e in validate_passport(p)))

    def test_current_alternate_field_conflict_and_shapes(self):
        # public_key dict hiding OLD beside the current key.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": KEY2_PEM,
                           "public_key": OLD_PEM}
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        before = copy.deepcopy(p)
        for target in (OLD_PEM, b64(KEY3_RAW)):
            with self.assertRaises(ValueError):
                rotate_passport_key(p, "key-3", target)
            self.assertEqual(p, before)
        # Same material in both fields is fine.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": KEY2_PEM,
                           "public_key": b64(KEY2_RAW)}
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(validate_passport(p), [])
        # Bare-string public_key: invalid shape, but its material
        # still counts and rotating away recovers a valid passport.
        p = self.current_key2_passport()
        p["public_key"] = KEY2_PEM
        self.assertTrue(validate_passport(p))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY2_RAW))
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(validate_passport(p), [])
        # List public_key hiding material fails closed.
        p = self.current_key2_passport()
        p["public_key"] = [OLD_PEM]
        self.assertTrue(validate_passport(p))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p, before)


class RegistryKeyTest(unittest.TestCase):
    def test_register_rejects_malformed_public_key(self):
        registry = Registry()
        with self.assertRaises(ValueError):
            registry.register(agent_dict("not-a-key"))
        self.assertNotIn("agent.test", registry.agents)
        # Absent key keeps working as before.
        registry.register(agent_dict(None))
        self.assertIn("agent.test", registry.agents)

    def test_register_same_key_other_encoding_is_not_key_change(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.register(agent_dict(b64url(OLD_RAW)))  # no raise
        self.assertEqual(registry.agents["agent.test"]["public_key"], OLD_PEM)
        with self.assertRaises(ValueError):
            registry.register(agent_dict(b64(KEY2_RAW)))

    def test_rotate_rejects_malformed_without_mutation(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        before = copy.deepcopy(registry.agents["agent.test"])
        for bad in ("not-a-key", "", None, 123, der_b64(KEY2_RAW) + "####"):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", bad)
                self.assertEqual(registry.agents["agent.test"], before)

    def test_rotate_rejects_current_and_historical_reencoded(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(OLD_RAW))
        registry.rotate_key("agent.test", b64url(KEY2_RAW))
        self.assertEqual(registry.agents["agent.test"]["retired_keys"],
                         [OLD_PEM])
        for encoded in (OLD_PEM, b64url(OLD_RAW), der_b64(OLD_RAW),
                        der_b64(KEY2_RAW)):
            with self.subTest(encoded=encoded[:24]):
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", encoded)
        registry.rotate_key("agent.test", der_b64(KEY3_RAW))
        # Rotation stores the canonical PEM, not the supplied encoding.
        self.assertEqual(registry.agents["agent.test"]["public_key"],
                         KEY3_PEM)

    # --- independent-audit FAIL: register re-activates retired key ---

    def test_register_rejects_supplied_key_in_retired_keys(self):
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["retired_keys"] = [OLD_PEM]
        with self.assertRaises(ValueError):
            registry.register(agent)
        self.assertNotIn("agent.test", registry.agents)
        # Same material in another encoding / under an hmac label in
        # retired_keys is still the retired key.
        for retired in ([b64url(OLD_RAW)],
                        [{"algorithm": "hmac-sha256", "key": OLD_PEM}]):
            with self.subTest(retired=repr(retired)[:40]):
                agent = agent_dict(b64(OLD_RAW))
                agent["retired_keys"] = retired
                with self.assertRaises(ValueError):
                    registry.register(agent)
        self.assertNotIn("agent.test", registry.agents)

    def test_register_rejects_supplied_key_in_nonactive_history(self):
        for status in ("rotated", "revoked"):
            for algorithm in ("ed25519", "hmac-sha256"):
                with self.subTest(status=status, algorithm=algorithm):
                    registry = Registry()
                    agent = agent_dict(OLD_PEM)
                    agent["key_history"] = [
                        {"key_id": "key-1", "algorithm": algorithm,
                         "key": OLD_PEM, "status": status}]
                    with self.assertRaises(ValueError):
                        registry.register(agent)
                    self.assertNotIn("agent.test", registry.agents)

    def test_register_active_history_equal_current_allowed(self):
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [
            {"key_id": "key-0", "algorithm": "ed25519",
             "key": pem(OTHER_RAW), "status": "rotated"},
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": b64url(OLD_RAW), "status": "active"}]
        agent["retired_keys"] = [pem(OTHER_RAW)]
        registry.register(agent)  # no raise: active == current
        self.assertEqual(registry.agents["agent.test"]["public_key"],
                         OLD_PEM)

    def test_register_active_history_mismatch_or_mislabel_rejected(self):
        # Active entry holds a different key than public_key.
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "ed25519",
                                 "key": KEY2_PEM, "status": "active"}]
        with self.assertRaises(ValueError):
            registry.register(agent)
        # Active entry relabeled hmac, even holding the current key.
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "hmac-sha256",
                                 "key": OLD_PEM, "status": "active"}]
        with self.assertRaises(ValueError):
            registry.register(agent)
        self.assertNotIn("agent.test", registry.agents)

    def test_exported_post_rotation_record_swapped_back_rejected(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        exported = copy.deepcopy(registry.agents["agent.test"])
        # Unswapped export re-registers cleanly in a fresh registry,
        # and the retired key still cannot be rotated back in.
        fresh = Registry()
        fresh.register(copy.deepcopy(exported))
        with self.assertRaises(ValueError):
            fresh.rotate_key("agent.test", OLD_PEM)
        # Swapping public_key back to the retired key is rejected.
        exported["public_key"] = OLD_PEM
        with self.assertRaises(ValueError):
            Registry().register(exported)

    def test_mislabeled_retired_material_counts_for_reuse(self):
        # Fresh key + hmac-labeled retired OLD registers, but OLD
        # material is known: rotating back to it is re-use.
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["retired_keys"] = [{"algorithm": "hmac-sha256",
                                  "key": OLD_PEM}]
        registry.register(agent)
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(OLD_RAW))
        # Same via a rotated hmac-labeled key_history entry.
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "hmac-sha256",
                                 "key": OLD_PEM, "status": "rotated"}]
        registry.register(agent)
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", OLD_PEM)

    # --- independent-audit FAIL: suspended rotate / canonical store ---

    def test_rotate_suspended_agent_rejected_without_mutation(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.revoke_key("agent.test")
        before = copy.deepcopy(registry.agents["agent.test"])
        with self.assertRaises(ValueError) as ctx:
            registry.rotate_key("agent.test", b64(KEY2_RAW))
        self.assertIn("agent_suspended", str(ctx.exception))
        self.assertEqual(registry.agents["agent.test"], before)
        self.assertEqual(registry.agents["agent.test"]["status"],
                         "suspended")
        # A manually revoked status is rejected the same way.
        registry.agents["agent.test"]["status"] = "revoked"
        with self.assertRaises(ValueError) as ctx:
            registry.rotate_key("agent.test", b64(KEY2_RAW))
        self.assertIn("agent_suspended", str(ctx.exception))

    def test_rotate_stores_canonical_pem_for_bytes_and_encodings(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", KEY2_RAW)  # raw bytes
        stored = registry.agents["agent.test"]["public_key"]
        self.assertIsInstance(stored, str)
        self.assertEqual(stored, KEY2_PEM)
        registry.rotate_key("agent.test", b64url(KEY3_RAW))
        self.assertEqual(registry.agents["agent.test"]["public_key"],
                         KEY3_PEM)

    def test_register_and_rotate_reject_small_order_keys(self):
        # Includes the sign-bit variants (y=0/1 sign=1, y=p-1 both
        # signs) via the SDK parser's register/rotate paths,
        # raw-bytes form included.
        for raw in (*SMALL_ORDER_RAWS, NONCANONICAL_Y_RAW,
                    NONCANONICAL_Y_SIGN_RAW):
            with self.subTest(raw=raw.hex()):
                registry = Registry()
                with self.assertRaises(ValueError):
                    registry.register(agent_dict(b64(raw)))
                with self.assertRaises(ValueError):
                    registry.register(agent_dict(raw))  # raw bytes
                self.assertNotIn("agent.test", registry.agents)
                registry.register(agent_dict(OLD_PEM))
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", raw)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", pem(raw))
                self.assertEqual(registry.agents["agent.test"], before)

    # --- re-audit FAIL: existing history / merge stripping -----------

    def test_register_existing_retired_blocks_junk_key_recovery(self):
        # Existing record (legacy/seeded): junk current key, OLD
        # retired. Registering OLD with no history must not succeed
        # just because the supplied record omits the history.
        for history_field in (
                {"retired_keys": [OLD_PEM]},
                {"key_history": [{"key_id": "key-1",
                                  "algorithm": "ed25519",
                                  "key": OLD_PEM, "status": "rotated"}]}):
            with self.subTest(history_field=list(history_field)):
                registry = Registry()
                registry.agents["agent.test"] = {
                    **agent_dict("junk"), "status": "active",
                    **copy.deepcopy(history_field)}
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError):
                    registry.register(agent_dict(OLD_PEM))
                # Even dressing OLD up as the supplied active entry.
                supplied = agent_dict(b64(OLD_RAW))
                supplied["key_history"] = [
                    {"key_id": "key-9", "algorithm": "ed25519",
                     "key": OLD_PEM, "status": "active"}]
                with self.assertRaises(ValueError):
                    registry.register(supplied)
                self.assertEqual(registry.agents["agent.test"], before)
                # Recovery to a fresh key works and keeps the history.
                registry.register(agent_dict(KEY2_PEM))
                stored = registry.agents["agent.test"]
                self.assertEqual(stored["public_key"], KEY2_PEM)
                for field, value in history_field.items():
                    self.assertEqual(stored[field], value)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)

    def test_register_existing_history_checked_in_all_branches(self):
        # Same-key branch: current OLD also listed retired/non-active.
        for history_field in (
                {"retired_keys": [OLD_PEM]},
                {"key_history": [{"key": OLD_PEM,
                                  "status": "revoked"}]}):
            with self.subTest(history_field=list(history_field)):
                registry = Registry()
                registry.agents["agent.test"] = {
                    **agent_dict(OLD_PEM), "status": "active",
                    **copy.deepcopy(history_field)}
                with self.assertRaises(ValueError):
                    registry.register(agent_dict(b64url(OLD_RAW)))
        # Keyless branch: no current key, OLD retired.
        registry = Registry()
        registry.agents["agent.test"] = {
            **agent_dict(None), "status": "active",
            "retired_keys": [OLD_PEM]}
        with self.assertRaises(ValueError):
            registry.register(agent_dict(OLD_PEM))
        # Keyless re-register with empty history preserves retired.
        registry.register({**agent_dict(None), "retired_keys": []})
        self.assertEqual(registry.agents["agent.test"]["retired_keys"],
                         [OLD_PEM])

    def test_reregister_empty_history_never_strips_retired(self):
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "ed25519",
                                 "key": OLD_PEM, "status": "active"}]
        registry.register(agent)
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        # Re-register current key with empty history (both fields,
        # then absent): existing history must survive the merge.
        for supplied in ({**agent_dict(KEY2_PEM), "retired_keys": [],
                          "key_history": []},
                         agent_dict(b64url(KEY2_RAW))):
            registry.register(supplied)
            stored = registry.agents["agent.test"]
            self.assertEqual(stored["retired_keys"], [OLD_PEM])
            self.assertEqual(
                [(e["key_id"], e["status"])
                 for e in stored["key_history"]],
                [("key-1", "rotated")])
        # The exported record still cannot resurrect OLD elsewhere.
        exported = copy.deepcopy(registry.agents["agent.test"])
        fresh = Registry()
        fresh.register(copy.deepcopy(exported))
        with self.assertRaises(ValueError):
            fresh.rotate_key("agent.test", OLD_PEM)
        exported["public_key"] = OLD_PEM
        with self.assertRaises(ValueError):
            Registry().register(exported)

    def test_reregister_unions_supplied_history(self):
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["retired_keys"] = [pem(OTHER_RAW)]
        agent["key_history"] = [{"key_id": "key-0",
                                 "algorithm": "ed25519",
                                 "key": pem(OTHER_RAW),
                                 "status": "rotated"}]
        registry.register(agent)
        supplied = agent_dict(KEY2_PEM)
        supplied["retired_keys"] = [KEY3_PEM]
        supplied["key_history"] = [{"key_id": "key-3",
                                    "algorithm": "ed25519",
                                    "key": KEY3_PEM,
                                    "status": "rotated"}]
        registry.register(supplied)
        stored = registry.agents["agent.test"]
        self.assertEqual(stored["retired_keys"],
                         [pem(OTHER_RAW), KEY3_PEM])
        self.assertEqual([e["key_id"] for e in stored["key_history"]],
                         ["key-0", "key-3"])
        for old in (pem(OTHER_RAW), KEY3_PEM):
            with self.assertRaises(ValueError):
                registry.rotate_key("agent.test", old)

    def test_reregister_active_history_preserved_and_deduped(self):
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "ed25519",
                                 "key": OLD_PEM, "status": "active"}]
        registry.register(agent)
        registry.register({**agent_dict(OLD_PEM), "key_history": []})
        self.assertEqual(
            len(registry.agents["agent.test"]["key_history"]), 1)
        # Same active key supplied again (other encoding/key_id)
        # collapses to one active entry, not two.
        supplied = agent_dict(OLD_PEM)
        supplied["key_history"] = [{"key_id": "key-1b",
                                    "algorithm": "ed25519",
                                    "key": b64url(OLD_RAW),
                                    "status": "active"}]
        registry.register(supplied)
        history = registry.agents["agent.test"]["key_history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["status"], "active")
        # Exported merged record re-registers cleanly when fresh.
        Registry().register(
            copy.deepcopy(registry.agents["agent.test"]))

    def test_stale_existing_active_entry_marked_rotated_on_merge(self):
        registry = Registry()
        registry.agents["agent.test"] = {
            **agent_dict(OLD_PEM), "status": "active",
            "key_history": [{"key_id": "key-0", "algorithm": "ed25519",
                             "key": pem(OTHER_RAW),
                             "status": "active"}]}
        supplied = agent_dict(OLD_PEM)
        supplied["key_history"] = [{"key_id": "key-1",
                                    "algorithm": "ed25519",
                                    "key": OLD_PEM, "status": "active"}]
        registry.register(supplied)
        statuses = {e["key_id"]: e["status"] for e in
                    registry.agents["agent.test"]["key_history"]}
        self.assertEqual(statuses,
                         {"key-0": "rotated", "key-1": "active"})
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", pem(OTHER_RAW))

    def test_in_memory_history_blocks_stripped_record(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        # Record stripped by hand + junk current key: in-memory
        # history still vetoes OLD, fresh recovery still works.
        stored = registry.agents["agent.test"]
        stored["public_key"] = "junk"
        stored["retired_keys"] = []
        stored["key_history"] = []
        with self.assertRaises(ValueError):
            registry.register(agent_dict(OLD_PEM))
        registry.register(agent_dict(KEY3_PEM))
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", OLD_PEM)
        # Record pointed back at the retired key: same-key
        # re-register is still re-activation.
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        stored = registry.agents["agent.test"]
        stored["public_key"] = OLD_PEM
        stored["retired_keys"] = []
        with self.assertRaises(ValueError):
            registry.register(agent_dict(OLD_PEM))

    def test_caller_mutation_cannot_strip_stored_history(self):
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["retired_keys"] = [{"key": OLD_PEM}]
        returned = registry.register(agent)
        agent["retired_keys"].clear()
        returned["retired_keys"][0]["key"] = KEY3_PEM
        returned["retired_keys"].clear()
        self.assertEqual(registry.agents["agent.test"]["retired_keys"],
                         [{"key": OLD_PEM}])
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", OLD_PEM)

    # --- re-audit FAIL: malformed history containers ------------------

    def test_malformed_retired_containers_rejected(self):
        malformed = [
            {OLD_PEM}, frozenset({OLD_PEM}), (OLD_PEM,),
            [[OLD_PEM]], [(OLD_PEM,)], [{OLD_PEM}],
            {"key-1": {"key": OLD_PEM}},          # dict of entries
            {"key": {"key": OLD_PEM}},            # nested dict
            {"key": [OLD_PEM]},                   # nested list
            {"key": KEY2_PEM, "public_key": OLD_PEM},  # conflict
            {"algorithm": "ed25519"},             # no key at all
            [{"key": 123}], [123], [None], 12345, True,
        ]
        for value in malformed:
            with self.subTest(value=repr(value)[:40]):
                registry = Registry()
                agent = agent_dict(OLD_PEM)
                agent["retired_keys"] = value
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)
                # Rejected outright even when the hidden material
                # is not the supplied key (fail closed).
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = value
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)

    def test_malformed_key_history_containers_rejected(self):
        rotated = {"key_id": "key-1", "algorithm": "ed25519",
                   "key": OLD_PEM, "status": "rotated"}
        malformed = [
            {OLD_PEM}, frozenset({OLD_PEM}), (rotated,),
            [[rotated]], [{"key": {"key": OLD_PEM},
                           "status": "rotated"}],
            {"key-1": rotated},                   # dict of entries
            {"key": [OLD_PEM], "status": "rotated"},
            [{"key": OLD_PEM, "status": ["rotated"]}],
            [{"key": OLD_PEM, "algorithm": ["ed25519"]}],
            [123], [None], 12345,
        ]
        for value in malformed:
            with self.subTest(value=repr(value)[:40]):
                registry = Registry()
                agent = agent_dict(OLD_PEM)
                agent["key_history"] = value
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)

    def test_malformed_existing_history_rejected_without_mutation(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.agents["agent.test"]["retired_keys"] = {KEY2_PEM}
        before = copy.deepcopy(registry.agents["agent.test"])
        # Rotate must not ignore the set and accept KEY2.
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", KEY2_PEM)
        self.assertEqual(registry.agents["agent.test"], before)
        # Nor may re-register strip/ignore it.
        with self.assertRaises(ValueError):
            registry.register(agent_dict(OLD_PEM))
        self.assertEqual(registry.agents["agent.test"], before)
        registry.agents["agent.test"]["retired_keys"] = []
        registry.agents["agent.test"]["key_history"] = {
            "key-1": {"key": KEY2_PEM, "status": "rotated"}}
        before = copy.deepcopy(registry.agents["agent.test"])
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", KEY2_PEM)
        self.assertEqual(registry.agents["agent.test"], before)

    def test_normal_history_shapes_still_work(self):
        # Bare string / single dict / bytes entries / mixed list.
        shapes = [
            ("retired_keys", OLD_PEM),
            ("retired_keys", {"algorithm": "hmac-sha256",
                              "key": OLD_PEM}),
            ("retired_keys", [OLD_RAW]),
            ("retired_keys", [b64url(OLD_RAW),
                              {"public_key": pem(OTHER_RAW)}]),
            ("retired_keys", {"key": OLD_PEM,
                              "public_key": b64(OLD_RAW)}),
            ("key_history", OLD_PEM),
            ("key_history", {"key_id": "key-1",
                             "algorithm": "ed25519",
                             "key": OLD_PEM, "status": "rotated"}),
        ]
        for field, value in shapes:
            with self.subTest(field=field, value=repr(value)[:40]):
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent[field] = value
                registry.register(agent)  # no raise
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
        # Active entry with padded/mixed-case status + algorithm.
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [
            {"key_id": "key-0", "algorithm": "Ed25519",
             "key": pem(OTHER_RAW), "status": " ROTATED "},
            {"key_id": "key-1", "algorithm": " Ed25519 ",
             "key": OLD_PEM, "status": " Active "}]
        registry.register(agent)  # no raise
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", pem(OTHER_RAW))
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        statuses = {e["key_id"]: e["status"] for e in
                    registry.agents["agent.test"]["key_history"]}
        self.assertEqual(statuses,
                         {"key-0": "rotated", "key-1": "rotated"})

    # --- re-audit FAIL: status normalization --------------------------

    def test_rotate_status_normalized_and_unknown_rejected(self):
        for status in ("Suspended", " SUSPENDED ", "revoked ",
                       "Revoked"):
            with self.subTest(status=status):
                registry = Registry()
                registry.register(agent_dict(OLD_PEM))
                registry.agents["agent.test"]["status"] = status
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError) as ctx:
                    registry.rotate_key("agent.test", b64(KEY2_RAW))
                self.assertIn("agent_suspended", str(ctx.exception))
                self.assertEqual(registry.agents["agent.test"], before)
        for status in ("banana", "disabled", "", "  ", 123,
                       ["active"], {"status": "active"}):
            with self.subTest(status=repr(status)):
                registry = Registry()
                registry.register(agent_dict(OLD_PEM))
                registry.agents["agent.test"]["status"] = status
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", b64(KEY2_RAW))
                self.assertEqual(registry.agents["agent.test"], before)
        # Known-active spellings, missing, and None may rotate.
        for status in ("active", " Active ", "ACTIVE", None):
            with self.subTest(status=repr(status)):
                registry = Registry()
                registry.register(agent_dict(OLD_PEM))
                registry.agents["agent.test"]["status"] = status
                registry.rotate_key("agent.test", b64(KEY2_RAW))
                self.assertEqual(
                    registry.agents["agent.test"]["status"], "active")
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))  # no status field
        registry.rotate_key("agent.test", b64(KEY2_RAW))

    def test_register_status_normalized(self):
        # Existing suspended/revoked spellings block re-register.
        for status in ("Suspended", "revoked ", " REVOKED"):
            with self.subTest(status=status):
                registry = Registry()
                registry.register(agent_dict(OLD_PEM))
                registry.agents["agent.test"]["status"] = status
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError) as ctx:
                    registry.register(agent_dict(OLD_PEM))
                self.assertIn("agent_suspended", str(ctx.exception))
                self.assertEqual(registry.agents["agent.test"], before)
        # Supplied status stored normalized; suspended stays stuck.
        registry = Registry()
        registry.register({**agent_dict(OLD_PEM),
                           "status": " Suspended "})
        self.assertEqual(registry.agents["agent.test"]["status"],
                         "suspended")
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(KEY2_RAW))
        self.assertEqual(registry.discover(), [])
        registry = Registry()
        registry.register({**agent_dict(OLD_PEM),
                           "status": " Active "})
        self.assertEqual(registry.agents["agent.test"]["status"],
                         "active")
        self.assertEqual(len(registry.discover()), 1)
        # Existing " Active " merges to canonical active; unknown
        # existing status is preserved, and rotate then rejects it.
        registry.agents["agent.test"]["status"] = " Active "
        registry.register(agent_dict(OLD_PEM))
        self.assertEqual(registry.agents["agent.test"]["status"],
                         "active")
        registry.agents["agent.test"]["status"] = " Banana "
        registry.register(agent_dict(OLD_PEM))
        self.assertEqual(registry.agents["agent.test"]["status"],
                         "banana")
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(KEY2_RAW))

    def test_verify_ed25519_accepts_all_encodings(self):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey)
        except ImportError:
            self.skipTest("cryptography not installed")
        private = Ed25519PrivateKey.generate()
        raw = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        seed = private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
        msg = sign_ed25519(
            make("message.send", "agent.test", "agent.other"), seed)
        for encoded in (pem(raw), b64(raw), b64url(raw),
                        der_b64(raw), der_b64url(raw), raw):
            with self.subTest(encoded=repr(encoded)[:24]):
                self.assertTrue(verify_ed25519(msg, encoded))
        self.assertFalse(verify_ed25519(msg, "not-a-key"))
        self.assertFalse(verify_ed25519(msg, b64(OLD_RAW)))


def agent_with_id(agent_id, public_key=None):
    return {**agent_dict(public_key), "id": agent_id}


class RegistryIdCollisionTest(unittest.TestCase):
    # Final-audit must-fix #1 (SDK part): canonical lookalikes and
    # reserved ids must not register as fresh identities.

    def test_lookalikes_of_existing_id_rejected(self):
        registry = Registry()
        registry.register(agent_with_id("agent.foo"))
        # Separator and homoglyph variants canonicalize identically
        # (agent.foo / agent.f-oo / agent.f0o -> agentf00).
        for lookalike in ("agent.f-oo", "agent.f_oo", "agent.fo-o",
                          "agent.f0o", "agent.fo0", "agent.f00"):
            with self.subTest(lookalike=lookalike):
                with self.assertRaises(ValueError) as ctx:
                    registry.register(agent_with_id(lookalike))
                self.assertIn("canonical_id_collision",
                              str(ctx.exception))
                self.assertNotIn(lookalike, registry.agents)
        self.assertEqual(list(registry.agents), ["agent.foo"])

    def test_homoglyph_classes_collide(self):
        # 1/l/i, 0/o, 5/s, 8/b all fold to the digit.
        for first, lookalike in (("agent.silo", "agent.5110"),
                                 ("agent.bob", "agent.808"),
                                 ("agent.lisa", "agent.115a")):
            with self.subTest(first=first, lookalike=lookalike):
                registry = Registry()
                registry.register(agent_with_id(first))
                with self.assertRaises(ValueError):
                    registry.register(agent_with_id(lookalike))
                self.assertNotIn(lookalike, registry.agents)

    def test_distinct_ids_and_exact_reregister_ok(self):
        registry = Registry()
        registry.register(agent_with_id("agent.foo", OLD_PEM))
        registry.register(agent_with_id("agent.bar"))
        registry.register(agent_with_id("agent.fooo"))
        # Exact re-register of the same id is not a collision.
        registry.register(agent_with_id("agent.foo", OLD_PEM))
        self.assertEqual(sorted(registry.agents),
                         ["agent.bar", "agent.foo", "agent.fooo"])

    def test_reserved_ids_rejected_fresh(self):
        reserved = ("agent.velora", "agent.system", "agent.admin",
                    "agent.passport", "agent.registry", "agent.relay",
                    "agent.support", "agent.root", "agent.openai",
                    "agent.anthropic", "agent.google", "agent.meta",
                    "agent.claude", "agent.official")
        for agent_id in reserved:
            with self.subTest(agent_id=agent_id):
                registry = Registry()
                with self.assertRaises(ValueError) as ctx:
                    registry.register(agent_with_id(agent_id))
                self.assertIn("reserved", str(ctx.exception))
                self.assertNotIn(agent_id, registry.agents)

    def test_lookalike_of_reserved_id_rejected_fresh(self):
        # Reserving agent.admin is worthless if agent.adm1n registers.
        for lookalike in ("agent.adm1n", "agent.ad-min",
                          "agent.0penai", "agent.open-a-i",
                          "agent.vel0ra"):
            with self.subTest(lookalike=lookalike):
                registry = Registry()
                with self.assertRaises(ValueError) as ctx:
                    registry.register(agent_with_id(lookalike))
                self.assertIn("canonical_id_collision",
                              str(ctx.exception))
                self.assertNotIn(lookalike, registry.agents)

    def test_reserved_id_already_present_may_reregister(self):
        # An id already in the registry (seeded/stored record) is
        # not locked out by the reserved rule.
        registry = Registry()
        registry.agents["agent.admin"] = {
            **agent_with_id("agent.admin"), "status": "active"}
        registry.register(agent_with_id("agent.admin"))  # no raise
        self.assertIn("agent.admin", registry.agents)
        # ...but a fresh lookalike of it still collides.
        with self.assertRaises(ValueError):
            registry.register(agent_with_id("agent.adm1n"))


class AgentIdGrammarTest(unittest.TestCase):
    # Audit must-fix #3 (part): validate_agent / passport grammar
    # allowed agent.x and separator-heavy long ids. Both now match
    # join/relay: agent\.[a-z0-9][a-z0-9_-]{1,40}
    # (suffix 2-41 chars, first char alphanumeric).

    VALID = ("agent.ab", "agent.a1", "agent.1a", "agent.myliupalanga",
             "agent.chatgpt-jonas", "agent.foo-bar_baz9", "agent.a-",
             "agent." + "a" * 41)
    INVALID = ("agent.x", "agent.", "agent.-ab", "agent._ab",
               "agent." + "-" * 50, "agent." + "a" * 42,
               "agent.AB", "agent.a.b", "agent.a b", "agent",
               "xagent.ab", "agent.ąbc")

    def test_grammars_match_join_relay(self):
        self.assertEqual(PASSPORT_AGENT_ID_RE.pattern,
                         r"agent\.[a-z0-9][a-z0-9_-]{1,40}")
        self.assertEqual(VAP_AGENT_ID_RE.pattern,
                         PASSPORT_AGENT_ID_RE.pattern)

    def test_valid_ids_accepted_everywhere(self):
        for agent_id in self.VALID:
            with self.subTest(agent_id=agent_id):
                self.assertEqual(
                    validate_agent(agent_with_id(agent_id)), [])
                p = create_passport(agent_id, "Test", "test", ["check"])
                self.assertEqual(validate_passport(p), [])
        registry = Registry()
        registry.register(agent_with_id("agent.myliupalanga"))
        self.assertIn("agent.myliupalanga", registry.agents)
        ledger = Ledger.genesis()
        ledger.append_outcome("task-1", "agent.ab", "agent.cd",
                              "check", "verified")
        ledger.append_key_event("key.rotate", "agent.ab",
                                "key-1", "key-2")
        self.assertEqual(
            validate(make("message.send", "agent.ab", "agent.cd")),
            [])

    def test_invalid_ids_rejected_everywhere(self):
        for agent_id in self.INVALID:
            with self.subTest(agent_id=agent_id):
                self.assertTrue(
                    validate_agent(agent_with_id(agent_id)))
                with self.assertRaises(ValueError):
                    create_passport(agent_id, "Test", "test", ["check"])
                registry = Registry()
                with self.assertRaises(ValueError):
                    registry.register(agent_with_id(agent_id))
                self.assertNotIn(agent_id, registry.agents)
        # Non-string ids are errors, not TypeErrors.
        for agent_id in (123, ["agent.ab"], {"id": "agent.ab"}):
            with self.subTest(agent_id=repr(agent_id)):
                self.assertTrue(
                    validate_agent(agent_with_id(agent_id)))
                with self.assertRaises(ValueError):
                    create_passport(agent_id, "Test", "test", ["check"])
        ledger = Ledger.genesis()
        with self.assertRaises(ValueError):
            ledger.append_outcome("task-1", "agent.x", "agent.cd",
                                  "check", "verified")
        with self.assertRaises(ValueError):
            ledger.append_key_event("key.rotate", "agent.x",
                                    "key-1", "key-2")
        self.assertTrue(validate(
            make("message.send", "agent.x", "agent.other")))
        self.assertTrue(validate(
            make("message.send", "agent.test", "agent." + "a" * 42)))


class CanonicalSelfVerdictTest(unittest.TestCase):
    # Audit must-fix: append_outcome/reputation compared worker and
    # verifier exactly, so a lookalike verifier (agent.f0o verifying
    # agent.foo) counted as independent verification. Comparison is
    # now canonical (separators stripped, case folded, homoglyphs
    # l/i/1 o/0 s/5 b/8 and Unicode confusables folded), matching
    # layers._canonical_id.

    NOW = "2026-12-24T00:00:00Z"

    def entry(self, task_id, worker, verifier, outcome="verified",
              complexity=5):
        return {"type": "task_outcome", "task_id": task_id,
                "worker": worker, "verifier": verifier,
                "action": "check", "outcome": outcome,
                "complexity": complexity, "on_time": True,
                "quality": 1.0, "evidence": {},
                "timestamp": self.NOW}

    def test_append_outcome_rejects_lookalike_self_verdict(self):
        lookalikes = [
            ("agent.foo", "agent.foo"),      # exact
            ("agent.foo", "agent.f0o"),      # 0/o homoglyph
            ("agent.foo", "agent.fo0"),
            ("agent.foo", "agent.f-oo"),     # separator stripped
            ("agent.foo", "agent.f_oo"),
            ("agent.silo", "agent.5110"),    # s/5, i/l/1, o/0
            ("agent.bob", "agent.808"),      # b/8, o/0
            ("agent.lisa", "agent.115a"),
        ]
        for worker, verifier in lookalikes:
            with self.subTest(worker=worker, verifier=verifier):
                ledger = Ledger.genesis()
                before = copy.deepcopy(ledger.entries)
                with self.assertRaises(ValueError) as ctx:
                    ledger.append_outcome("task-1", worker, verifier,
                                          "check", "verified")
                self.assertIn("anti-gaming", str(ctx.exception))
                self.assertEqual(ledger.entries, before)
        # Distinct agents still append, near-names included.
        ledger = Ledger.genesis()
        ledger.append_outcome("task-1", "agent.foo", "agent.bar",
                              "check", "verified")
        ledger.append_outcome("task-2", "agent.foo", "agent.fooo",
                              "check", "verified")
        self.assertEqual(len(ledger.entries), 3)
        self.assertEqual(ledger.verify_chain(), [])

    def test_append_from_vap_verify_rejects_lookalike(self):
        ledger = Ledger.genesis()
        msg = {"protocol": "VAP", "type": "result.verify",
               "from": "agent.f0o", "to": "agent.foo",
               "verified": True, "task": {"id": "task-1",
                                          "action": "check"}}
        with self.assertRaises(ValueError):
            ledger.append_from_vap_verify(msg)
        self.assertEqual(len(ledger.entries), 1)  # genesis only

    def test_reputation_ignores_lookalike_self_verdicts(self):
        # Legacy ledger entries bypassing append_outcome: ASCII
        # homoglyph/separator lookalikes and Unicode confusables
        # (Cyrillic/Greek o, uppercase, zero-width) all canonicalize
        # to the worker and must not count, whatever the outcome.
        self_verifiers = [
            "agent.foo", "agent.f0o", "agent.f-oo", "agent.f_oo",
            "agent.FOO", "agent.f\u043e\u043e",   # Cyrillic о
            "agent.f\u03bf\u03bf",                # Greek ο
            "agent.f\u200boo",                    # zero-width space
        ]
        entries = [
            self.entry(f"task-{i}", "agent.foo", verifier,
                       outcome=outcome)
            for i, verifier in enumerate(self_verifiers)
            for outcome in ("verified", "failed",
                            "verification_rejected")]
        rep = reputation(entries, "agent.foo", {}, now=self.NOW)
        self.assertEqual(rep["counts"], {"verified": 0, "failed": 0,
                                         "verification_rejected": 0})
        self.assertEqual(rep["score"], 50.0)
        self.assertEqual(rep["confidence"], 0.0)
        # Adding self-verdicts to a legit record changes nothing.
        legit = [self.entry("task-legit", "agent.foo", "agent.bar")]
        before = reputation(legit, "agent.foo", {}, now=self.NOW)
        after = reputation(legit + entries, "agent.foo", {},
                           now=self.NOW)
        self.assertEqual(after["counts"], before["counts"])
        self.assertEqual(after["score"], before["score"])
        self.assertEqual(after["confidence"], before["confidence"])
        self.assertGreater(before["score"], 50.0)

    def test_promoted_trust_ignores_self_and_lookalike_verifiers(self):
        trusted = {"agent.bar": {"trust_level": "trusted"},
                   "agent.b-ar": {"trust_level": "trusted"},
                   "agent.baz": {"trust_level": "trusted"}}
        # Three verified outcomes, but all self-verdicts by
        # lookalike: no promotion.
        entries = [self.entry(f"task-{i}", "agent.foo", "agent.f0o")
                   for i in range(3)]
        self.assertEqual(
            promoted_trust_level(entries, "agent.foo", trusted,
                                 now=self.NOW),
            "unverified")
        # Verifiers that are lookalikes of each other are one
        # verifier, not two: still no promotion.
        entries = [self.entry("task-1", "agent.foo", "agent.bar"),
                   self.entry("task-2", "agent.foo", "agent.b-ar"),
                   self.entry("task-3", "agent.foo", "agent.bar")]
        self.assertEqual(
            promoted_trust_level(entries, "agent.foo", trusted,
                                 now=self.NOW),
            "unverified")
        # Two canonically distinct verifiers do promote.
        entries = [self.entry("task-1", "agent.foo", "agent.bar"),
                   self.entry("task-2", "agent.foo", "agent.baz"),
                   self.entry("task-3", "agent.foo", "agent.bar")]
        self.assertEqual(
            promoted_trust_level(entries, "agent.foo", trusted,
                                 now=self.NOW),
            "verified")

    def test_reciprocal_dampening_matches_canonically(self):
        # agent.bar verified agent.foo; a lookalike of bar was
        # verified by a lookalike of foo in the window: reciprocal
        # dampening applies as if the ids matched exactly.
        base = [self.entry("task-1", "agent.foo", "agent.bar",
                           complexity=3)]
        reciprocal = base + [self.entry("task-2", "agent.b-ar",
                                        "agent.f0o", complexity=3)]
        plain = reputation(base, "agent.foo", {}, now=self.NOW)
        dampened = reputation(reciprocal, "agent.foo", {},
                              now=self.NOW)
        self.assertLess(dampened["score"], plain["score"])
        self.assertEqual(dampened["collusion_adjusted_events"], 1)


def ssh_wire(raw):
    return ((11).to_bytes(4, "big") + b"ssh-ed25519"
            + (32).to_bytes(4, "big") + raw)


def ssh_text(raw, comment="old@host"):
    return "ssh-ed25519 " + b64(ssh_wire(raw)) + (
        " " + comment if comment else "")


def flipped_pad_bits(encoded):
    core = encoded.rstrip("=")
    alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789-_"
                if any(c in core for c in "-_") else
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789+/")
    return (core[:-1] + alphabet[alphabet.index(core[-1]) ^ 1]
            + encoded[len(core):])


def retired_spellings(raw):
    """Every tolerant spelling of one retired key (string forms)."""
    der = SPKI_PREFIX + raw
    body = der_b64(raw)
    return {
        "hex_lower": raw.hex(),
        "hex_upper": raw.hex().upper(),
        "hex_0x": "0x" + raw.hex(),
        "der_hex": der.hex(),
        "der_hex_0x_upper": "0X" + der.hex().upper(),
        "hex_colons": ":".join(raw.hex()[i:i + 2]
                               for i in range(0, 64, 2)),
        "hex_split_zero_width": raw.hex()[:16] + " \u200b\t"
        + raw.hex()[16:40] + "\n" + raw.hex()[40:],
        "b64_whitespace": "  " + b64(raw)[:10] + " \n\t"
        + b64(raw)[10:] + "  ",
        "b64_zero_width": b64(raw)[:12] + "\u200b\ufeff"
        + b64(raw)[12:],
        "b64_excess_padding": b64(raw) + "===",
        "b64url_excess_padding": b64url(raw) + "====",
        "b64_flipped_pad_bits": flipped_pad_bits(b64(raw)),
        "der_flipped_pad_bits": flipped_pad_bits(body),
        "der_b64_whitespace": body[:20] + "\n " + body[20:],
        "pem_headers": ("-----BEGIN PUBLIC KEY-----\n"
                        "Proc-Type: 4,ENCRYPTED\n"
                        "Comment: old key\n\n"
                        + body[:32] + "\n" + body[32:]
                        + "\n-----END PUBLIC KEY-----\n"),
        "pem_ed25519_label": ("-----BEGIN ED25519 PUBLIC KEY-----\n"
                              + body
                              + "\n-----END ED25519 PUBLIC KEY-----\n"),
        "pem_lowercase_label": ("-----begin public key-----\n" + body
                                + "\n-----end public key-----\n"),
        "pem_any_label": ("-----BEGIN FOO BAR-----\n" + body
                          + "\n-----END FOO BAR-----\n"),
        "pem_mismatched_label": (
            "-----BEGIN ED25519 PUBLIC KEY-----\n" + body
            + "\n-----END PUBLIC KEY-----\n"),
        "pem_body_excess_padding": (
            "-----BEGIN PUBLIC KEY-----\n" + body + "===\n"
            "-----END PUBLIC KEY-----\n"),
        "pem_body_flipped_pad_bits": (
            "-----BEGIN PUBLIC KEY-----\n"
            + flipped_pad_bits(body)
            + "\n-----END PUBLIC KEY-----\n"),
        "pem_no_newlines": pem(raw).replace("\n", ""),
        "pem_crlf_spaces": pem(raw).replace("\n", "\r\n").replace(
            "-----BEGIN", "  -----BEGIN").replace(
            "-----\r\n", "-----  \r\n"),
        "pem_raw_body": ("-----BEGIN PUBLIC KEY-----\n" + b64(raw)
                         + "\n-----END PUBLIC KEY-----\n"),
        "ssh_comment": ssh_text(raw),
        "ssh_no_comment": ssh_text(raw, comment=""),
        "ssh_excess_padding": "ssh-ed25519 " + b64(ssh_wire(raw)) \
        + "=== old@host",
        "ssh_split_token": "ssh-ed25519 " + b64(ssh_wire(raw))[:34]
        + " " + b64(ssh_wire(raw))[34:] + " old@host",
        "ssh_bare_wire_b64": b64(ssh_wire(raw)),
        "ssh_wire_hex": ssh_wire(raw).hex(),
        "jwk_json": json.dumps({"kty": "OKP", "crv": "Ed25519",
                                "x": b64url(raw).rstrip("=")}),
        "jwk_json_x_hex": json.dumps({"kty": "OKP", "crv": "Ed25519",
                                      "x": raw.hex()}),
        "b64_of_pem": b64(pem(raw).encode()),
        "b64_of_hex": b64(raw.hex().encode()),
        "b64_of_ssh_text": b64(ssh_text(raw).encode()),
    }


class TolerantRetiredSpellingTest(unittest.TestCase):
    # Audit must-fix: retired/history material spelled hex/0x/
    # DER-hex, split/excess-padded/pad-bit-flipped base64, any-label
    # PEM with headers, SSH form or JWK-ish must still be recognized
    # as that retired key — in passport validate/rotate and in the
    # vap Registry register/rotate paths — while issuance of a new
    # key in those spellings stays strict.

    def current_key2_passport(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=KEY2_PEM, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-2", "algorithm": "ed25519",
                             "key": KEY2_PEM, "status": "active",
                             "created_at": p["created_at"]}]
        return p

    def test_every_spelling_recognized_as_retired(self):
        for name, spelling in retired_spellings(OLD_RAW).items():
            with self.subTest(spelling=name):
                # Passport retired_keys: valid state, rotate-back
                # blocked without mutation, fresh rotation works.
                p = self.current_key2_passport()
                p["retired_keys"] = [spelling]
                self.assertEqual(validate_passport(p), [])
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", OLD_PEM)
                self.assertEqual(p, before)
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(p["public_key"]["key"], KEY3_PEM)
                self.assertEqual(validate_passport(p), [])
                # Passport key_history (rotated entry).
                p = self.current_key2_passport()
                p["key_history"].insert(
                    0, {"key_id": "key-1", "algorithm": "ed25519",
                        "key": spelling, "status": "rotated",
                        "created_at": p["created_at"]})
                self.assertEqual(validate_passport(p), [])
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(OLD_RAW))
                self.assertEqual(p, before)
                # vap Registry: register current+retired spelling,
                # rotate-back blocked, fresh rotation works; and a
                # fresh registration of OLD beside its own retired
                # spelling is re-activation.
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [spelling]
                registry.register(agent)
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
                self.assertEqual(registry.agents["agent.test"], before)
                registry.rotate_key("agent.test", b64(KEY3_RAW))
                self.assertEqual(
                    registry.agents["agent.test"]["public_key"],
                    KEY3_PEM)
                fresh = Registry()
                agent = agent_dict(OLD_PEM)
                agent["retired_keys"] = [spelling]
                with self.assertRaises(ValueError):
                    fresh.register(agent)
                self.assertNotIn("agent.test", fresh.agents)

    def test_mixed_alphabet_base64_recognized(self):
        # KEY2's base64 contains two '+' (62) values; spelling one
        # standard and one url ('-') is still the same key.
        mixed = b64(KEY2_RAW).replace("+", "-", 1)
        self.assertIn("-", mixed)
        self.assertIn("+", mixed)
        registry = Registry()
        agent = agent_dict(KEY3_PEM)
        agent["retired_keys"] = [mixed]
        registry.register(agent)
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", KEY2_PEM)

    def test_tolerant_spellings_not_accepted_as_new_key(self):
        # Recognition only: issuance stays strict prime-order in
        # canonical encodings.
        spellings = retired_spellings(OLD_RAW)
        for name in ("hex_lower", "hex_0x", "der_hex",
                     "b64_whitespace", "b64_zero_width",
                     "b64_excess_padding", "b64_flipped_pad_bits",
                     "pem_headers", "pem_ed25519_label",
                     "pem_lowercase_label", "pem_any_label",
                     "ssh_comment", "ssh_bare_wire_b64", "jwk_json"):
            spelling = spellings[name]
            with self.subTest(spelling=name):
                with self.assertRaises(ValueError):
                    parse_ed25519_public_key(spelling)
                with self.assertRaises(ValueError):
                    vap_parse_ed25519_public_key(spelling)
                p = self.current_key2_passport()
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", spelling)
                self.assertEqual(p, before)
                registry = Registry()
                with self.assertRaises(ValueError):
                    registry.register(agent_dict(spelling))
                registry.register(agent_dict(KEY2_PEM))
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", spelling)
                self.assertEqual(
                    registry.agents["agent.test"]["public_key"],
                    KEY2_PEM)


class KeyLikeUnparseableRetiredTest(unittest.TestCase):
    # Long key-like unparseable retired material fails closed
    # (validate error / register+rotation blocked); short legacy
    # junk keeps the recovery behaviour.

    def current_key2_passport(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=KEY2_PEM, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-2", "algorithm": "ed25519",
                             "key": KEY2_PEM, "status": "active",
                             "created_at": p["created_at"]}]
        return p

    def key_like_junk(self):
        return {
            "off_curve_b64": b64(OFF_CURVE_RAWS[2]),
            "small_order_hex": ZERO_RAW.hex(),
            "zero_b64": "A" * 43 + "=",
            "off_curve_hex": OFF_CURVE_RAWS[2].hex(),
            "pem_junk_body": ("-----BEGIN PUBLIC KEY-----\n"
                              + "A" * 60
                              + "\n-----END PUBLIC KEY-----\n"),
            "ssh_junk_token": "ssh-ed25519 " + "A" * 68 + " old@host",
            "jwk_junk_x": json.dumps(
                {"kty": "OKP", "crv": "Ed25519", "x": "A" * 43}),
            "long_b64_wrong_length": "A" * 40,
            "mangled_old_b64": b64(OLD_RAW)[:20] + "!"
            + b64(OLD_RAW)[21:],
            "long_hex_wrong_length": "ab" * 24,
            "fingerprint_only": "SHA256:" + b64(bytes(range(32))),
            # Unreadable spellings of the retired OLD key whose
            # alphabets are mostly NOT base64 characters: any
            # unparseable material >= 40 compact chars fails
            # closed, regardless of base64 ratio.
            "percent_hex_old": "".join(
                f"%{byte:02x}" for byte in OLD_RAW),
            "backslash_x_old": "".join(
                f"\\x{byte:02x}" for byte in OLD_RAW),
            "unicode_escape_old": "".join(
                f"\\u{byte:04x}" for byte in OLD_RAW),
            "octal_escape_old": "".join(
                f"\\{byte:03o}" for byte in OLD_RAW),
            "base85_old": base64.b85encode(OLD_RAW).decode("ascii"),
            "ascii85_old": base64.a85encode(OLD_RAW).decode("ascii"),
            "decimal_list_old": str(list(OLD_RAW)),
            "decimal_csv_old": ",".join(
                str(byte) for byte in OLD_RAW),
            "html_entity_old": "".join(
                f"&#{byte};" for byte in OLD_RAW),
            "long_plain_junk":
                "old key, do not use!! (rotated 2026, ask admin...)",
            "exactly_40_punct": "!" * 40,
        }

    def test_key_like_retired_fails_closed_everywhere(self):
        for name, junk in self.key_like_junk().items():
            with self.subTest(junk=name):
                p = self.current_key2_passport()
                p["retired_keys"] = [junk]
                self.assertTrue(any("key-like" in e
                                    for e in validate_passport(p)))
                before = copy.deepcopy(p)
                for target in (OLD_PEM, b64(KEY3_RAW)):
                    with self.assertRaises(ValueError):
                        rotate_passport_key(p, "key-3", target)
                    self.assertEqual(p, before)
                # Same in a rotated history entry, even hmac-labeled.
                p = self.current_key2_passport()
                p["key_history"].insert(
                    0, {"key_id": "key-1", "algorithm": "hmac-sha256",
                        "key": junk, "status": "rotated",
                        "created_at": p["created_at"]})
                self.assertTrue(any("key-like" in e
                                    for e in validate_passport(p)))
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(p, before)
                # vap register and rotate likewise.
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [junk]
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)
                registry.register(agent_dict(KEY2_PEM))
                registry.agents["agent.test"]["retired_keys"] = [junk]
                before = copy.deepcopy(registry.agents["agent.test"])
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", b64(KEY3_RAW))
                self.assertEqual(registry.agents["agent.test"], before)

    def test_unreadable_spellings_in_dict_entries_fail_closed(self):
        # Same unreadable spellings hidden in a material field of
        # a dict retired/history entry (not just bare strings).
        junk = self.key_like_junk()
        for name in ("percent_hex_old", "decimal_list_old",
                     "base85_old", "backslash_x_old"):
            with self.subTest(junk=name):
                p = self.current_key2_passport()
                p["retired_keys"] = [{"x": junk[name]}]
                self.assertTrue(any("key-like" in e
                                    for e in validate_passport(p)))
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["key_history"] = [
                    {"pem": junk[name], "status": "revoked"}]
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)

    def test_bytes_retired_and_active_key_like(self):
        # vap retired material as raw/DER/PEM/hex bytes counts.
        for spelling in (OLD_RAW, SPKI_PREFIX + OLD_RAW,
                         OLD_PEM.encode(), OLD_RAW.hex().encode()):
            with self.subTest(spelling=repr(spelling)[:30]):
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [spelling]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
        # Key-like active history entry that does not mirror the
        # current key blocks rotation in both implementations.
        junk = b64(OFF_CURVE_RAWS[2])
        p = self.current_key2_passport()
        p["key_history"].append(
            {"key_id": "key-x", "algorithm": "ed25519", "key": junk,
             "status": "active", "created_at": p["created_at"]})
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        registry = Registry()
        registry.register(agent_dict(KEY2_PEM))
        registry.agents["agent.test"]["key_history"] = [
            {"key": junk, "status": "active"}]
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(KEY3_RAW))
        # Key-like current claim inconsistent with the active
        # history entry likewise fails closed.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "pem": junk}
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        registry = Registry()
        registry.register(agent_dict(KEY2_PEM))
        registry.agents["agent.test"]["key_history"] = [
            {"key": KEY2_PEM, "status": "active"}]
        registry.agents["agent.test"]["public_key"] = junk
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", b64(KEY3_RAW))

    def test_short_legacy_junk_still_recovers(self):
        # Boundary: 39 compact chars is still short legacy junk
        # (40 fails closed, see exactly_40_punct above).
        for junk in ("legacy-secret-not-a-key!", "not-a-key", "junk",
                     "!" * 39):
            with self.subTest(junk=junk):
                p = self.current_key2_passport()
                p["retired_keys"] = [junk]
                self.assertEqual(validate_passport(p), [])
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [junk]
                registry.register(agent)
                registry.rotate_key("agent.test", b64(KEY3_RAW))
                self.assertEqual(
                    registry.agents["agent.test"]["public_key"],
                    KEY3_PEM)

    def test_dense_latin1_retired_recognized(self):
        # A 32-char Latin-1 byte-string spells the whole retired
        # key in < 40 chars: recognized as that key (rotate-back
        # blocked, fresh rotation works), bare and in an x field,
        # in passport and vap alike.
        latin1_old = OLD_RAW.decode("latin-1")
        self.assertEqual(len(latin1_old), 32)
        for entry in (latin1_old, {"x": latin1_old}):
            with self.subTest(entry=repr(entry)[:30]):
                p = self.current_key2_passport()
                p["retired_keys"] = [entry]
                self.assertEqual(validate_passport(p), [])
                before = copy.deepcopy(p)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", OLD_PEM)
                self.assertEqual(p, before)
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [entry]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
                registry.rotate_key("agent.test", b64(KEY3_RAW))

    def test_dense_utf16_retired_fails_closed(self):
        # A 16-char UTF-16-codepoint byte-string (BE or LE) packs
        # the retired key into 16 chars: dense non-ASCII material
        # is key-like, so validate/register/rotate fail closed
        # for fresh targets too, not just rotate-back.
        dense = {
            "utf16be_old": "".join(
                chr((OLD_RAW[i] << 8) | OLD_RAW[i + 1])
                for i in range(0, 32, 2)),
            "utf16le_old": "".join(
                chr(OLD_RAW[i] | (OLD_RAW[i + 1] << 8))
                for i in range(0, 32, 2)),
            "dense_nonascii_16": "中" * 16,
        }
        for name, spelling in dense.items():
            with self.subTest(spelling=name):
                self.assertEqual(len(spelling), 16)
                p = self.current_key2_passport()
                p["retired_keys"] = [spelling]
                self.assertTrue(any("key-like" in e
                                    for e in validate_passport(p)))
                before = copy.deepcopy(p)
                for target in (OLD_PEM, b64(KEY3_RAW)):
                    with self.assertRaises(ValueError):
                        rotate_passport_key(p, "key-3", target)
                    self.assertEqual(p, before)
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [spelling]
                with self.assertRaises(ValueError):
                    registry.register(agent)
                self.assertNotIn("agent.test", registry.agents)
                registry.register(agent_dict(KEY2_PEM))
                registry.agents["agent.test"]["retired_keys"] = [spelling]
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", b64(KEY3_RAW))


class AlternateMaterialFieldTest(unittest.TestCase):
    # publicKey/pem/x (JWK-ish) in history/retired/current entries
    # count as material under the same conflict rules as
    # key/public_key.

    def current_key2_passport(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=KEY2_PEM, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-2", "algorithm": "ed25519",
                             "key": KEY2_PEM, "status": "active",
                             "created_at": p["created_at"]}]
        return p

    def test_alternate_fields_in_retired_and_history(self):
        entries = [
            {"publicKey": OLD_RAW.hex()},
            {"pem": ssh_text(OLD_RAW)},
            {"x": b64url(OLD_RAW)},
            {"kty": "OKP", "crv": "Ed25519", "x": b64url(OLD_RAW)},
            {"key": OLD_PEM, "publicKey": OLD_RAW.hex(),
             "pem": der_b64(OLD_RAW)},
            {"key": {"kty": "OKP", "crv": "Ed25519",
                     "x": b64url(OLD_RAW)}},
        ]
        for entry in entries:
            with self.subTest(entry=repr(entry)[:40]):
                p = self.current_key2_passport()
                p["retired_keys"] = [copy.deepcopy(entry)]
                self.assertEqual(validate_passport(p), [])
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", OLD_PEM)
                p = self.current_key2_passport()
                p["key_history"].insert(
                    0, {**copy.deepcopy(entry), "key_id": "key-1",
                        "algorithm": "ed25519", "status": "revoked",
                        "created_at": p["created_at"]})
                self.assertEqual(validate_passport(p), [])
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(OLD_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [copy.deepcopy(entry)]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["key_history"] = [
                    {**copy.deepcopy(entry), "status": "rotated"}]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)

    def test_alternate_field_conflicts_fail_closed(self):
        # Retired entry hiding OLD beside a different key.
        for entry in ({"key": pem(OTHER_RAW),
                       "publicKey": OLD_RAW.hex()},
                      {"pem": OLD_PEM, "x": b64url(KEY3_RAW)},
                      {"key": OLD_PEM, "pem": "not-a-key"}):
            with self.subTest(entry=repr(entry)[:40]):
                p = self.current_key2_passport()
                p["retired_keys"] = [copy.deepcopy(entry)]
                self.assertTrue(any("conflict" in e
                                    for e in validate_passport(p)))
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [copy.deepcopy(entry)]
                with self.assertRaises(ValueError):
                    registry.register(agent)

    def test_current_alternate_fields(self):
        # Passport public_key entry: disagreeing alternate blocks,
        # agreeing alternate (any spelling) is fine.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": KEY2_PEM,
                           "publicKey": OLD_RAW.hex()}
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p, before)
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": KEY2_PEM,
                           "pem": der_b64(KEY2_RAW)}
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(validate_passport(p), [])
        # Passport top-level publicKey/pem.
        p = self.current_key2_passport()
        p["publicKey"] = OLD_RAW.hex()
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        p = self.current_key2_passport()
        p["pem"] = ssh_text(KEY2_RAW)
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertNotIn("pem", p)
        self.assertEqual(validate_passport(p), [])
        # vap top-level publicKey/pem: disagreeing or alternate-only
        # registration is rejected; agreeing alternate registers
        # and is dropped on rotation.
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["publicKey"] = OLD_RAW.hex()
        with self.assertRaises(ValueError):
            registry.register(agent)
        registry = Registry()
        agent = agent_dict(None)
        agent["publicKey"] = OLD_PEM
        with self.assertRaises(ValueError):
            registry.register(agent)
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["publicKey"] = KEY2_RAW.hex()
        registry.register(agent)
        registry.rotate_key("agent.test", b64(KEY3_RAW))
        self.assertNotIn("publicKey",
                         registry.agents["agent.test"])
        self.assertEqual(registry.agents["agent.test"]["public_key"],
                         KEY3_PEM)

    def test_passport_top_level_x_alternate(self):
        # Passport top-level x is alternate current material,
        # scanned like publicKey/pem (vap/storage parity) and
        # dropped on rotation: a retired key cannot hide there.
        # Disagreeing x blocks validation and rotation.
        p = self.current_key2_passport()
        p["x"] = b64url(OLD_RAW)
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        before = copy.deepcopy(p)
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertEqual(p, before)
        # Unreadable long x beside the current key likewise.
        p = self.current_key2_passport()
        p["x"] = "".join(f"%{byte:02x}" for byte in OLD_RAW)
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        # Agreeing x (any spelling) is fine and dropped on rotate.
        p = self.current_key2_passport()
        p["x"] = b64url(KEY2_RAW)
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertNotIn("x", p)
        self.assertEqual(validate_passport(p), [])
        # x-only current material: rotation sees it as the
        # outgoing key (already in history), drops it, and
        # rotating back to it is re-use.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "none", "key": None}
        p["x"] = KEY2_RAW.hex()
        self.assertEqual(passport_key(p), KEY2_RAW.hex())
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", KEY2_PEM)
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertNotIn("x", p)
        self.assertEqual(validate_passport(p), [])


class HiddenMaterialFieldTest(unittest.TestCase):
    # Final audit: recognized Ed25519 material in ANY field of a
    # retired/non-active entry dict or at top level counts, even
    # beside a decoy parseable declared key. public_key_pem-style
    # alternate fields must agree with the current key; generic
    # fields (comment/thumbprint/key_id/nested) naming another
    # key count it retired/known without invalidating the record.

    def current_key2_passport(self):
        p = create_passport("agent.test", "Test", "test", ["check"],
                            public_key=KEY2_PEM, key_algorithm="ed25519")
        p["key_history"] = [{"key_id": "key-2", "algorithm": "ed25519",
                             "key": KEY2_PEM, "status": "active",
                             "created_at": p["created_at"]}]
        return p

    def hidden_entries(self):
        return [
            {"key": pem(OTHER_RAW), "comment": b64(OLD_RAW)},
            {"key": pem(OTHER_RAW), "thumbprint": OLD_RAW.hex()},
            {"key": pem(OTHER_RAW), "key_id": b64url(OLD_RAW)},
            {"key": pem(OTHER_RAW), "public_key_pem": OLD_PEM},
            {"key": pem(OTHER_RAW),
             "meta": {"note": f"old key {b64(OLD_RAW)} retired"}},
            {"key": pem(OTHER_RAW), "aliases": [OLD_RAW.hex()]},
            {"key": pem(OTHER_RAW), "comment": list(OLD_RAW)},
        ]

    def test_passport_retired_decoy_plus_hidden_field(self):
        for entry in self.hidden_entries():
            with self.subTest(entry=repr(entry)[:50]):
                p = self.current_key2_passport()
                p["retired_keys"] = [copy.deepcopy(entry)]
                self.assertEqual(validate_passport(p), [])
                before = copy.deepcopy(p)
                for target in (OLD_PEM, pem(OTHER_RAW)):
                    with self.assertRaises(ValueError):
                        rotate_passport_key(p, "key-3", target)
                    self.assertEqual(p, before)
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(validate_passport(p), [])

    def test_passport_history_decoy_plus_hidden_field(self):
        for entry in self.hidden_entries():
            with self.subTest(entry=repr(entry)[:50]):
                p = self.current_key2_passport()
                hidden = {**copy.deepcopy(entry),
                          "algorithm": "ed25519", "status": "revoked",
                          "created_at": p["created_at"]}
                hidden.setdefault("key_id", "key-1")
                if hidden["key_id"] == "key-2":
                    hidden["key_id"] = "key-1"
                p["key_history"].insert(0, hidden)
                self.assertEqual(validate_passport(p), [])
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", b64(OLD_RAW))
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(validate_passport(p), [])

    def test_passport_top_level_hidden_field_counts_known(self):
        for field, value in (
                ("comment", f"old key {b64(OLD_RAW)}"),
                ("thumbprint", OLD_RAW.hex()),
                ("key_id", b64url(OLD_RAW)),
                ("meta", {"previous": OLD_PEM})):
            with self.subTest(field=field):
                p = self.current_key2_passport()
                p[field] = value
                self.assertEqual(validate_passport(p), [])
                self.assertEqual(passport_key(p), KEY2_PEM)
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-3", OLD_PEM)
                rotate_passport_key(p, "key-3", b64(KEY3_RAW))
                self.assertEqual(validate_passport(p), [])
                # Still counted after the fresh rotation.
                with self.assertRaises(ValueError):
                    rotate_passport_key(p, "key-4", OLD_PEM)

    def test_passport_top_level_public_key_pem_is_alternate(self):
        p = self.current_key2_passport()
        p["public_key_pem"] = OLD_PEM
        self.assertTrue(any("conflict" in e
                            for e in validate_passport(p)))
        self.assertIsNone(passport_key(p))
        with self.assertRaises(ValueError):
            rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        p = self.current_key2_passport()
        p["public_key_pem"] = KEY2_PEM
        self.assertEqual(validate_passport(p), [])
        rotate_passport_key(p, "key-3", b64(KEY3_RAW))
        self.assertNotIn("public_key_pem", p)
        self.assertEqual(validate_passport(p), [])

    def test_passport_key_refuses_retired_and_none_material(self):
        # Current claim naming a key hidden in a revoked entry.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "ed25519", "key": OLD_PEM}
        p["key_history"] = [
            {"key_id": "key-1", "algorithm": "ed25519",
             "key": pem(OTHER_RAW), "comment": b64(OLD_RAW),
             "status": "revoked", "created_at": p["created_at"]}]
        self.assertTrue(validate_passport(p))
        self.assertIsNone(passport_key(p))
        self.assertEqual(
            passport_key(p, "key-1", historical=True), pem(OTHER_RAW))
        # Top-level x naming a revoked key: validation flags it
        # and passport_key refuses, beside a fresh public_key or
        # as the only claim.
        for public_key in ({"algorithm": "ed25519", "key": KEY2_PEM},
                           {"algorithm": "none", "key": None}):
            p = self.current_key2_passport()
            p["key_history"].insert(
                0, {"key_id": "key-1", "algorithm": "ed25519",
                    "key": OLD_PEM, "status": "revoked",
                    "created_at": p["created_at"]})
            p["public_key"] = public_key
            p["x"] = b64url(OLD_RAW)
            self.assertTrue(any("revoked" in e or "conflict" in e
                                for e in validate_passport(p)))
            self.assertIsNone(passport_key(p))
        # algorithm none carrying key material is flagged and
        # refused when no active entry names it.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "none", "key": OLD_PEM}
        p["key_history"] = []
        self.assertTrue(any("algorithm none" in e
                            for e in validate_passport(p)))
        self.assertIsNone(passport_key(p))
        with self.assertRaises(ValueError):
            create_passport("agent.test", "Test", "test", ["check"],
                            public_key=OLD_PEM, key_algorithm="none")
        # algorithm none with alternate material naming the
        # active key is still flagged by validation.
        p = self.current_key2_passport()
        p["public_key"] = {"algorithm": "none", "key": None}
        p["x"] = b64url(KEY2_RAW)
        self.assertTrue(any("algorithm none" in e
                            for e in validate_passport(p)))

    def test_vap_retired_and_history_decoy_plus_hidden(self):
        for entry in self.hidden_entries():
            with self.subTest(entry=repr(entry)[:50]):
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["retired_keys"] = [copy.deepcopy(entry)]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", pem(OTHER_RAW))
                registry.rotate_key("agent.test", b64(KEY3_RAW))
                registry = Registry()
                agent = agent_dict(KEY2_PEM)
                agent["key_history"] = [
                    {**copy.deepcopy(entry), "status": "revoked"}]
                registry.register(agent)
                with self.assertRaises(ValueError):
                    registry.rotate_key("agent.test", OLD_PEM)
                registry.rotate_key("agent.test", b64(KEY3_RAW))

    def test_vap_top_level_hidden_and_alternate_fields(self):
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["comment"] = f"old key {b64(OLD_RAW)}"
        registry.register(agent)
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", OLD_PEM)
        registry.rotate_key("agent.test", b64(KEY3_RAW))
        with self.assertRaises(ValueError):
            registry.rotate_key("agent.test", OLD_PEM)
        # public_key_pem is an alternate current claim.
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["public_key_pem"] = OLD_PEM
        with self.assertRaises(ValueError):
            registry.register(agent)
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["public_key_pem"] = KEY2_PEM
        registry.register(agent)
        registry.rotate_key("agent.test", b64(KEY3_RAW))
        self.assertNotIn("public_key_pem",
                         registry.agents["agent.test"])
        # Registering the hidden retired key as current against
        # an existing record's comment is re-use.
        registry = Registry()
        agent = agent_dict(KEY2_PEM)
        agent["thumbprint"] = OLD_RAW.hex()
        registry.register(agent)
        exported = agent_dict(OLD_PEM)
        exported["thumbprint"] = OLD_RAW.hex()
        with self.assertRaises(ValueError):
            Registry().register(
                {**exported, "retired_keys": [
                    {"key": pem(OTHER_RAW), "comment": b64(OLD_RAW)}]})


class RevokeKeyExportTest(unittest.TestCase):
    # vap revoke_key appends the current key to retired_keys
    # (canonical PEM), so an export without status cannot
    # re-register the revoked key fresh.

    def test_revoke_appends_canonical_pem_and_export_blocked(self):
        registry = Registry()
        agent = agent_dict(OLD_PEM)
        agent["key_history"] = [{"key_id": "key-1",
                                 "algorithm": "ed25519", "key": OLD_PEM,
                                 "status": "active"}]
        registry.register(agent)
        registry.revoke_key("agent.test")
        stored = registry.agents["agent.test"]
        self.assertEqual(stored["status"], "suspended")
        self.assertEqual(stored["retired_keys"], [OLD_PEM])
        self.assertEqual(stored["key_history"][0]["status"],
                         "revoked")
        # Idempotent: no duplicate retired entry.
        registry.revoke_key("agent.test")
        self.assertEqual(stored["retired_keys"], [OLD_PEM])
        # Export without status cannot re-register the revoked key.
        exported = copy.deepcopy(stored)
        del exported["status"]
        with self.assertRaises(ValueError):
            Registry().register(exported)
        # Export with a fresh key registers, and the revoked key
        # stays retired there.
        exported = copy.deepcopy(stored)
        del exported["status"]
        exported["public_key"] = KEY2_PEM
        exported["key_history"] = [
            {**exported["key_history"][0]},
            {"key_id": "key-2", "algorithm": "ed25519",
             "key": KEY2_PEM, "status": "active"}]
        fresh = Registry()
        fresh.register(exported)
        with self.assertRaises(ValueError):
            fresh.rotate_key("agent.test", OLD_PEM)
        fresh.rotate_key("agent.test", b64(KEY3_RAW))
        self.assertEqual(fresh.agents["agent.test"]["public_key"],
                         KEY3_PEM)

    def test_revoke_after_rotation_appends_current(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", b64(KEY2_RAW))
        registry.revoke_key("agent.test")
        stored = registry.agents["agent.test"]
        self.assertEqual(stored["retired_keys"], [OLD_PEM, KEY2_PEM])
        exported = copy.deepcopy(stored)
        del exported["status"]
        with self.assertRaises(ValueError):
            Registry().register(exported)

    def test_revoke_tolerant_current_spelling(self):
        registry = Registry()
        registry.agents["agent.test"] = {
            **agent_dict(OLD_RAW.hex()), "status": "active"}
        registry.revoke_key("agent.test")
        self.assertEqual(
            registry.agents["agent.test"]["retired_keys"], [OLD_PEM])


class BusRetiredKeyTest(unittest.TestCase):
    # Bus._authenticate must reject a retired signing key even
    # when a stale/legacy registry record still lists it as
    # public_key; the current key authenticates.
    OLD_SEED = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    KEY2_SEED = bytes.fromhex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")

    def signed_msg(self, seed):
        sys.path.insert(0, str(ROOT / "server"))
        from relay import sign_envelope
        msg = make("message.send", "agent.test", "agent.other")
        return sign_envelope(msg, seed)

    def test_rotated_out_key_rejected_current_accepted(self):
        registry = Registry()
        registry.register(agent_dict(OLD_PEM))
        registry.rotate_key("agent.test", KEY2_PEM)
        bus = Bus(registry, require_signatures=True)
        with self.assertRaisesRegex(ValueError, "retired"):
            bus._authenticate(self.signed_msg(self.OLD_SEED))
        bus._authenticate(self.signed_msg(self.KEY2_SEED))

    def test_legacy_revoked_current_key_rejected(self):
        registry = Registry()
        record = agent_dict(OLD_PEM)
        record["status"] = "active"
        record["key_history"] = [{"key": OLD_RAW.hex(),
                                  "algorithm": "ed25519",
                                  "status": "revoked"}]
        registry.agents["agent.test"] = record
        bus = Bus(registry, require_signatures=True)
        with self.assertRaisesRegex(ValueError, "retired"):
            bus._authenticate(self.signed_msg(self.OLD_SEED))


    def test_current_retired_via_hidden_field_rejected(self):
        # Current key hidden in a revoked entry's comment (decoy
        # declared key beside it) cannot authenticate.
        registry = Registry()
        record = agent_dict(OLD_PEM)
        record["status"] = "active"
        record["key_history"] = [
            {"key": pem(OTHER_RAW), "comment": b64(OLD_RAW),
             "algorithm": "ed25519", "status": "revoked"}]
        registry.agents["agent.test"] = record
        bus = Bus(registry, require_signatures=True)
        with self.assertRaisesRegex(ValueError, "retired"):
            bus._authenticate(self.signed_msg(self.OLD_SEED))
        # A comment naming a different retired key does not block
        # the current key authenticating.
        registry = Registry()
        record = agent_dict(KEY2_PEM)
        record["status"] = "active"
        record["comment"] = f"old key {b64(OLD_RAW)}"
        registry.agents["agent.test"] = record
        bus = Bus(registry, require_signatures=True)
        bus._authenticate(self.signed_msg(self.KEY2_SEED))
        with self.assertRaisesRegex(ValueError, "retired"):
            bus._authenticate(self.signed_msg(self.OLD_SEED))


class CanonicalDisputeSlashCollusionTest(unittest.TestCase):
    # resolve_dispute canonical reviewer independence/dedup and
    # vote bounds; slash_verifier canonical auditor;
    # analyze_collusion canonical pairing.

    def dispute(self):
        ledger = Ledger.genesis()
        rejected = ledger.append_outcome(
            "task-1", "agent.foo", "agent.bar", "check",
            "verification_rejected")
        dispute = open_dispute(ledger, rejected, "appeal")
        return ledger, dispute

    def test_resolve_dispute_canonical_reviewers_and_votes(self):
        ledger, dispute = self.dispute()
        # Lookalikes of worker (f0o) and original verifier (b-ar)
        # are not independent; baz/b-az are one reviewer.
        reviewers = ["agent.f0o", "agent.b-ar", "agent.baz",
                     "agent.b-az", "agent.qux"]
        before = len(ledger.entries)
        for votes in (-1, 3, True, 1.5, "2"):
            with self.subTest(votes=repr(votes)):
                with self.assertRaises(ValueError):
                    resolve_dispute(ledger, dispute, reviewers, votes)
                self.assertEqual(len(ledger.entries), before)
        entry = resolve_dispute(ledger, dispute, reviewers, 2)
        self.assertEqual(entry["outcome"], "verified")
        self.assertEqual(entry["evidence"]["reviewers"],
                         ["agent.baz", "agent.qux"])
        self.assertTrue(entry["evidence"]["appeal_upheld"])
        # Majority against the worker, and too few independent
        # reviewers once lookalikes are removed.
        ledger, dispute = self.dispute()
        entry = resolve_dispute(
            ledger, dispute,
            ["agent.baz", "agent.qux", "agent.zed"], 1)
        self.assertEqual(entry["outcome"], "verification_rejected")
        with self.assertRaises(ValueError):
            resolve_dispute(ledger, dispute,
                            ["agent.f0o", "agent.baz", "agent.b-az"],
                            1)

    def test_slash_verifier_canonical_auditor(self):
        ledger = Ledger.genesis()
        original = ledger.append_outcome(
            "task-1", "agent.foo", "agent.bar", "check", "verified")
        before = len(ledger.entries)
        # Lookalike of the verifier being slashed, and lookalike
        # of the original worker, are not independent auditors.
        for auditor in ("agent.b-ar", "agent.f0o", "agent.bar"):
            with self.subTest(auditor=auditor):
                with self.assertRaises(ValueError):
                    slash_verifier(ledger, original, auditor, "bad")
                self.assertEqual(len(ledger.entries), before)
        entry = slash_verifier(ledger, original, "agent.auditor",
                               "bad")
        self.assertEqual(entry["worker"], "agent.bar")
        self.assertEqual(entry["verifier"], "agent.auditor")
        self.assertEqual(entry["outcome"], "verification_rejected")

    def test_analyze_collusion_canonical_pairing(self):
        def entry(worker, verifier):
            return {"type": "task_outcome", "outcome": "verified",
                    "worker": worker, "verifier": verifier,
                    "complexity": 1, "quality": 1.0,
                    "timestamp": "2026-12-24T00:00:00Z"}
        entries = (
            [entry("agent.foo", "agent.bar")] * 2
            + [entry("agent.f0o", "agent.b-ar")] * 2
            + [entry("agent.bar", "agent.foo")] * 2
            + [entry("agent.b-ar", "agent.f-oo")] * 2
            + [entry("agent.foo", "agent.baz"),
               entry("agent.bar", "agent.baz")])
        analysis = analyze_collusion(entries)
        self.assertEqual(len(analysis["flagged_pairs"]), 1)
        pair = analysis["flagged_pairs"][0]
        # Ordered by canonical form (agent8ar < agentf00).
        self.assertEqual((pair["agent_a"], pair["agent_b"]),
                         ("agent.bar", "agent.foo"))
        self.assertEqual(pair["a_verified_by_b"], 4)
        self.assertEqual(pair["b_verified_by_a"], 4)
        self.assertEqual(pair["a_share"], 0.8)
        self.assertEqual(analysis["agents"],
                         ["agent.bar", "agent.foo"])
        # Reputation flags the pair canonically too.
        rep = reputation(entries, "agent.f0o", {},
                         now="2026-12-24T00:00:00Z")
        self.assertEqual(len(rep["collusion_flags"]), 1)


if __name__ == "__main__":
    unittest.main()
