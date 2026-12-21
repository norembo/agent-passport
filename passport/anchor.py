"""Ledger anchoring prototype: anchor the Agent Passport ledger root
hash on Base Sepolia (testnet) so history cannot be rewritten
unnoticed, even by us. No coin, no mining: one tiny transaction
whose calldata carries the root hash.

Status: PROTOTYPE (2026-12-21). Payload building, chain verification
and EIP-1559 transaction construction/signing are implemented and
tested locally (stdlib only). Broadcasting needs a wallet funded
with free Base Sepolia testnet ETH from a public faucet -- see
docs/ANCHORING.md. NEVER use a mainnet key or real funds here;
chain_id is pinned to Base Sepolia (84532) and broadcast() refuses
any other chain.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from pathlib import Path

BASE_SEPOLIA_CHAIN_ID = 84532
BASE_MAINNET_CHAIN_ID = 8453
DEFAULT_RPC = "https://sepolia.base.org"
MAGIC = b"APANCHOR1:"
# Anchor tx is a 0-value self-transfer; only calldata matters.
ANCHOR_GAS_LIMIT = 60_000


# ---------------------------------------------------------------- ledger

def load_ledger(path: str | Path) -> list[dict]:
    entries = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def canonical_json(obj) -> str:
    """AP-CJSON-1 canonical JSON (docs/CANONICAL_JSON.md), identical to
    passport.passport.canonical. Imported lazily so this module stays
    usable standalone; falls back to the pre-v2 serialization only if
    the passport module is unavailable (historical ledger hashes are
    identical under both: its floats are non-integral)."""
    try:
        try:
            from passport.passport import canonical
        except ImportError:
            from passport import canonical  # type: ignore
        return canonical(obj)
    except ImportError:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)


def entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def verify_chain(entries: list[dict]) -> list[str]:
    """Full cryptographic verification of EVERY entry (audit 2026-12-21).

    Recalculates SHA-256 over canonical JSON for each entry, checks
    index continuity from 0, prev_hash links, hash format, and entry
    shape. Returns problems; empty list = chain cryptographically
    sound. Malformed entries are reported, never silently skipped."""
    problems = []
    if not isinstance(entries, list) or not entries:
        return ["ledger is empty or not a list"]
    prev = "0" * 64
    seen_ids = set()
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            problems.append(f"entry {i}: not a JSON object")
            continue
        if e.get("index") != i:
            problems.append(f"entry {i}: index discontinuity ({e.get('index')!r})")
        if e.get("prev_hash") != prev:
            problems.append(f"entry {i}: prev_hash mismatch")
        h = e.get("hash")
        if not isinstance(h, str) or len(h) != 64 or \
                any(c not in "0123456789abcdef" for c in h):
            problems.append(f"entry {i}: malformed hash")
            prev = h if isinstance(h, str) else prev
            continue
        try:
            recomputed = entry_hash(e)
        except (TypeError, ValueError) as exc:
            problems.append(f"entry {i}: not canonically serializable ({exc})")
            prev = h
            continue
        if recomputed != h:
            problems.append(f"entry {i}: hash mismatch (tampered content)")
        eid = e.get("entry_id")
        if eid is not None:
            if eid in seen_ids:
                problems.append(f"entry {i}: duplicate entry_id {eid}")
            seen_ids.add(eid)
        prev = h
    return problems


def verify_ledger(entries: list[dict], expected_root: str | None = None,
                  expected_entries: int | None = None) -> list[str]:
    """verify_chain + optional final-root / length expectations."""
    problems = verify_chain(entries)
    if expected_entries is not None and len(entries) != expected_entries:
        problems.append(
            f"entry count {len(entries)} != expected {expected_entries}")
    if expected_root is not None:
        root = entries[-1].get("hash") if entries and isinstance(entries[-1], dict) else None
        if root != expected_root:
            problems.append(f"final root {root} != expected {expected_root}")
    return problems


def ledger_root(entries: list[dict]) -> str:
    """Root hash = hash of the last entry (hash chain head)."""
    if not entries:
        raise ValueError("empty ledger")
    return entries[-1]["hash"]


def build_anchor_payload(entries: list[dict], anchored_at: str) -> dict:
    problems = verify_chain(entries)
    if problems:
        raise ValueError(f"refusing to anchor broken chain: {problems}")
    return {
        "v": 1,
        "root": ledger_root(entries),
        "entries": len(entries),
        "last_index": entries[-1].get("index", len(entries) - 1),
        "anchored_at": anchored_at,
    }


def payload_to_calldata(payload: dict) -> bytes:
    return MAGIC + json.dumps(payload, sort_keys=True,
                              separators=(",", ":")).encode()


def calldata_to_payload(data: bytes) -> dict:
    if not data.startswith(MAGIC):
        raise ValueError("not an Agent Passport anchor")
    return json.loads(data[len(MAGIC):])


def verify_anchor(payload: dict, entries: list[dict]) -> bool:
    """True if the anchored root matches this ledger at that height.

    Anchoring an older height still verifies after the ledger grows:
    the entry at last_index must carry the anchored root hash.
    """
    idx = payload.get("last_index")
    if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0 or idx >= len(entries):
        return False
    if payload.get("entries") != idx + 1:
        return False
    if verify_chain(entries[: idx + 1]):
        return False
    return entries[idx].get("hash") == payload.get("root")


# ------------------------------------------------- keccak-256 (pure python)
# hashlib.sha3_256 is NIST SHA-3, NOT Ethereum Keccak. Minimal Keccak-f1600.

_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
       0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
       0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
       0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41,
        45, 15, 21, 8, 18, 2, 61, 56, 14]
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    s = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        for rc in _RC:
            c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]
                 for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(
                        s[x + 5 * y], _RHO[x + 5 * y])
            for x in range(5):
                for y in range(5):
                    s[x + 5 * y] = b[x + 5 * y] ^ (
                        ~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
                    s[x + 5 * y] &= _M64
            s[0] ^= rc
    return b"".join(s[i].to_bytes(8, "little") for i in range(4))


# ------------------------------------------- secp256k1 signing (pure python)

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        m = 3 * x1 * x1 * pow(2 * y1, _P - 2, _P) % _P
    else:
        m = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (m * m - x1 - x2) % _P
    return x3, (m * (x1 - x3) - y1) % _P


def _mul(k: int, point=_G):
    r = None
    while k:
        if k & 1:
            r = _add(r, point)
        point = _add(point, point)
        k >>= 1
    return r


def address_from_private_key(privkey: bytes) -> str:
    x, y = _mul(int.from_bytes(privkey, "big"))
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


def _rfc6979(priv: int, digest: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % _N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(privkey: bytes, digest: bytes) -> tuple[int, int, int]:
    """ECDSA sign, low-s. Returns (r, s, recovery_id)."""
    priv = int.from_bytes(privkey, "big")
    z = int.from_bytes(digest, "big")
    k = _rfc6979(priv, digest)
    x, y = _mul(k)
    r = x % _N
    s = pow(k, _N - 2, _N) * (z + r * priv) % _N
    rec = y & 1
    if s > _N // 2:
        s = _N - s
        rec ^= 1
    return r, s, rec


# ------------------------------------------------------------------- RLP/tx

def rlp_encode(item) -> bytes:
    if isinstance(item, int):
        item = b"" if item == 0 else item.to_bytes(
            (item.bit_length() + 7) // 8, "big")
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        if len(item) <= 55:
            return bytes([0x80 + len(item)]) + item
        lb = len(item).to_bytes((len(item).bit_length() + 7) // 8, "big")
        return bytes([0xB7 + len(lb)]) + lb + item
    payload = b"".join(rlp_encode(i) for i in item)
    if len(payload) <= 55:
        return bytes([0xC0 + len(payload)]) + payload
    lb = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(lb)]) + lb + payload


def build_anchor_tx(payload: dict, sender: str, nonce: int,
                    max_priority_fee_wei: int, max_fee_wei: int,
                    chain_id: int = BASE_SEPOLIA_CHAIN_ID) -> list:
    """Unsigned EIP-1559 tx fields for a 0-value anchor self-transfer."""
    to = bytes.fromhex(sender.removeprefix("0x"))
    return [chain_id, nonce, max_priority_fee_wei, max_fee_wei,
            ANCHOR_GAS_LIMIT, to, 0, payload_to_calldata(payload), []]


def sign_tx(tx_fields: list, privkey: bytes) -> bytes:
    digest = keccak256(b"\x02" + rlp_encode(tx_fields))
    r, s, rec = sign_digest(privkey, digest)
    return b"\x02" + rlp_encode(tx_fields + [rec, r, s])


def generate_testnet_key() -> tuple[bytes, str]:
    """Fresh throwaway key for testnet only. Store it nowhere public."""
    while True:
        priv = secrets.token_bytes(32)
        if 1 <= int.from_bytes(priv, "big") < _N:
            return priv, address_from_private_key(priv)


def broadcast(raw_tx: bytes, rpc_url: str = DEFAULT_RPC,
              chain_id: int = BASE_SEPOLIA_CHAIN_ID) -> str:
    """Send a signed anchor tx. TODO(funded wallet): needs an address
    holding free Base Sepolia ETH from a public faucet, plus correct
    nonce/fees from eth_getTransactionCount / eth_gasPrice. Refuses
    mainnet by design in this prototype."""
    if chain_id != BASE_SEPOLIA_CHAIN_ID:
        raise ValueError("prototype is testnet-only (Base Sepolia 84532)")
    import urllib.request
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction",
        "params": ["0x" + raw_tx.hex()],
    }).encode()
    req = urllib.request.Request(
        rpc_url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        out = json.loads(resp.read())
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]  # tx hash
