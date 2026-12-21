import unittest
from pathlib import Path

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "anchor", Path(__file__).resolve().parents[1] / "passport" / "anchor.py")
_anchor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_anchor)
BASE_SEPOLIA_CHAIN_ID = _anchor.BASE_SEPOLIA_CHAIN_ID
address_from_private_key = _anchor.address_from_private_key
broadcast = _anchor.broadcast
build_anchor_payload = _anchor.build_anchor_payload
build_anchor_tx = _anchor.build_anchor_tx
calldata_to_payload = _anchor.calldata_to_payload
generate_testnet_key = _anchor.generate_testnet_key
keccak256 = _anchor.keccak256
ledger_root = _anchor.ledger_root
load_ledger = _anchor.load_ledger
payload_to_calldata = _anchor.payload_to_calldata
sign_tx = _anchor.sign_tx
verify_anchor = _anchor.verify_anchor
verify_chain = _anchor.verify_chain
verify_ledger = _anchor.verify_ledger

ROOT = Path(__file__).resolve().parents[1]


def fake_ledger(n=3):
    # Real canonical hashes: verify_chain now recalculates SHA-256 for
    # every entry (audit remediation 2026-12-21).
    entries, prev = [], "0" * 64
    for i in range(n):
        e = {"index": i, "entry_id": f"entry-{i}", "prev_hash": prev,
             "type": "task_outcome", "worker": "agent.a",
             "verifier": "agent.b", "outcome": "verified"}
        e["hash"] = _anchor.entry_hash(e)
        entries.append(e)
        prev = e["hash"]
    return entries


class AnchorTests(unittest.TestCase):
    def test_keccak_known_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_address_known_vector(self):
        # private key 1 -> well-known address
        self.assertEqual(
            address_from_private_key((1).to_bytes(32, "big")),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")

    def test_real_ledger_root_and_chain(self):
        entries = load_ledger(ROOT / "registry" / "ledger.jsonl")
        self.assertEqual(verify_chain(entries), [])
        self.assertEqual(ledger_root(entries), entries[-1]["hash"])

    def test_payload_roundtrip_and_verify(self):
        entries = fake_ledger()
        payload = build_anchor_payload(entries, "2026-12-21T00:00:00Z")
        back = calldata_to_payload(payload_to_calldata(payload))
        self.assertEqual(back, payload)
        self.assertTrue(verify_anchor(payload, entries))

    def test_anchor_verifies_after_ledger_grows(self):
        entries = fake_ledger(5)
        payload = build_anchor_payload(entries[:3], "2026-12-21T00:00:00Z")
        self.assertTrue(verify_anchor(payload, entries))

    def test_tampered_ledger_fails(self):
        entries = fake_ledger()
        payload = build_anchor_payload(entries, "2026-12-21T00:00:00Z")
        entries[2]["hash"] = "f" * 64
        self.assertFalse(verify_anchor(payload, entries))

    def test_broken_chain_refused(self):
        entries = fake_ledger()
        entries[1]["prev_hash"] = "f" * 64
        with self.assertRaises(ValueError):
            build_anchor_payload(entries, "2026-12-21T00:00:00Z")

    def test_signed_tx_shape(self):
        entries = fake_ledger()
        payload = build_anchor_payload(entries, "2026-12-21T00:00:00Z")
        priv, addr = generate_testnet_key()
        tx = build_anchor_tx(payload, addr, nonce=0,
                             max_priority_fee_wei=10**6,
                             max_fee_wei=10**7)
        self.assertEqual(tx[0], BASE_SEPOLIA_CHAIN_ID)
        raw = sign_tx(tx, priv)
        self.assertEqual(raw[0], 0x02)  # EIP-1559
        # calldata embedded in the signed tx
        self.assertIn(payload_to_calldata(payload), raw)
        # deterministic RFC6979 signing
        self.assertEqual(raw, sign_tx(tx, priv))

    def test_broadcast_refuses_mainnet(self):
        with self.assertRaises(ValueError):
            broadcast(b"\x02\x00", chain_id=8453)


if __name__ == "__main__":
    unittest.main()
