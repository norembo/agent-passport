"""Cryptographically signed passport revocation v1.0.

Revocation is permanent (unlike freeze): a revoked passport must never be
trusted again. Revocations live in an append-only, hash-chained ledger so
history cannot be silently rewritten, and each entry is Ed25519-signed by
the revoking authority (registry operator or the passport owner).
Duplicate revocation of the same agent is rejected.
"""
import base64
import hashlib
import json
from datetime import datetime, timezone


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _entry_hash(entry):
    body = {k: v for k, v in entry.items() if k not in ("hash", "signature")}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


class RevocationLedger:
    def __init__(self, entries=None):
        self.entries = list(entries) if entries else []

    def is_revoked(self, agent_id):
        return any(e["agent_id"] == agent_id for e in self.entries)

    def revoke(self, agent_id, authority, reason, private_key_pem, timestamp=None):
        if self.is_revoked(agent_id):
            raise ValueError(f"{agent_id} already revoked")
        from cryptography.hazmat.primitives import serialization
        entry = {
            "type": "passport.revoke",
            "agent_id": agent_id,
            "authority": authority,
            "reason": reason,
            "timestamp": timestamp or _now(),
            "prev_hash": self.entries[-1]["hash"] if self.entries else None,
        }
        entry["hash"] = _entry_hash(entry)
        key = serialization.load_pem_private_key(private_key_pem, password=None)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("private key must be Ed25519")
        entry["signature"] = {
            "algorithm": "ed25519",
            "value": base64.b64encode(key.sign(_canonical(
                {k: v for k, v in entry.items() if k != "signature"}
            ).encode())).decode(),
        }
        self.entries.append(entry)
        return entry

    def verify_chain(self, authority_public_keys=None):
        """Return list of problems; empty means valid. authority_public_keys:
        optional {authority: public_key_pem} to also check signatures."""
        problems = []
        prev = None
        seen = set()
        for i, e in enumerate(self.entries):
            if e.get("prev_hash") != prev:
                problems.append(f"entry {i}: prev_hash mismatch")
            if _entry_hash(e) != e.get("hash"):
                problems.append(f"entry {i}: hash mismatch")
            if e.get("type") != "passport.revoke":
                problems.append(f"entry {i}: bad type")
            if e.get("agent_id") in seen:
                problems.append(f"entry {i}: duplicate revocation")
            seen.add(e.get("agent_id"))
            if authority_public_keys is not None and e.get("authority") not in authority_public_keys:
                problems.append(f"entry {i}: unknown authority {e.get('authority')}")
            if e.get("signature", {}).get("algorithm") != "ed25519":
                problems.append(f"entry {i}: bad signature algorithm")
            if authority_public_keys and e.get("authority") in authority_public_keys:
                from cryptography.hazmat.primitives import serialization
                from cryptography.exceptions import InvalidSignature
                pub = serialization.load_pem_public_key(
                    authority_public_keys[e["authority"]])
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                if not isinstance(pub, Ed25519PublicKey):
                    problems.append(f"entry {i}: authority key not Ed25519"); prev = e.get("hash"); continue
                body = {k: v for k, v in e.items() if k != "signature"}
                try:
                    pub.verify(base64.b64decode(e["signature"]["value"]),
                               _canonical(body).encode())
                except Exception:
                    problems.append(f"entry {i}: bad signature")
            prev = e.get("hash")
        return problems

    def to_jsonl(self):
        return "\n".join(_canonical(e) for e in self.entries) + ("\n" if self.entries else "")

    @classmethod
    def from_jsonl(cls, text):
        return cls([json.loads(line) for line in text.splitlines() if line.strip()])
