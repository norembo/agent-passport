#!/usr/bin/env python3
"""Signed ledger checkpoint: root hash + entry count + timestamp.

Detects truncation/forking: a ledger shorter than the checkpoint, or with a
different hash at the checkpoint index, has been tampered with.
Sign with an Ed25519 private key PEM: --key agent-key.pem --signer agent.muse
Verify: --verify checkpoint.json --public-key key.pem
"""
import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger  # noqa: E402


def make_checkpoint(ledger_path=None):
    path = Path(ledger_path) if ledger_path else ROOT / "registry" / "ledger.jsonl"
    ledger = Ledger.from_jsonl(path.read_text(encoding="utf-8")) if path.exists() else Ledger()
    errors = ledger.verify_chain()
    if errors:
        raise SystemExit(f"ledger chain invalid: {errors}")
    entries = ledger.entries
    return {
        "type": "ledger.checkpoint",
        "entries": len(entries),
        "root_hash": entries[-1]["hash"] if entries else None,
        "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }


def canonical(checkpoint):
    return json.dumps({k: checkpoint[k] for k in ("type", "entries", "root_hash", "timestamp")},
                      sort_keys=True, separators=(",", ":")).encode()


def sign(checkpoint, private_key_pem, signer):
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    checkpoint["signer"] = signer
    checkpoint["signature"] = {
        "algorithm": "ed25519",
        "value": base64.b64encode(key.sign(canonical(checkpoint))).decode(),
    }
    return checkpoint


def verify(checkpoint, public_key_pem, ledger_path=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    key = serialization.load_pem_public_key(public_key_pem)
    try:
        key.verify(base64.b64decode(checkpoint["signature"]["value"]), canonical(checkpoint))
    except InvalidSignature:
        return {"valid": False, "reason": "bad signature"}
    path = Path(ledger_path) if ledger_path else ROOT / "registry" / "ledger.jsonl"
    ledger = Ledger.from_jsonl(path.read_text(encoding="utf-8")) if path.exists() else Ledger()
    if len(ledger.entries) < checkpoint["entries"]:
        return {"valid": False, "reason": "ledger truncated",
                "checkpoint_entries": checkpoint["entries"],
                "ledger_entries": len(ledger.entries)}
    if checkpoint["entries"] and ledger.entries[checkpoint["entries"] - 1]["hash"] != checkpoint["root_hash"]:
        return {"valid": False, "reason": "root hash mismatch (fork)"}
    return {"valid": True, "entries": len(ledger.entries),
            "checkpoint_entries": checkpoint["entries"]}


def main():
    parser = argparse.ArgumentParser(prog="ledger-checkpoint")
    parser.add_argument("--key", help="Ed25519 private key PEM to sign")
    parser.add_argument("--signer", default="agent.muse")
    parser.add_argument("--output", default="registry/checkpoint.json")
    parser.add_argument("--verify", help="checkpoint.json to verify")
    parser.add_argument("--public-key", help="Ed25519 public key PEM")
    args = parser.parse_args()
    if args.verify:
        checkpoint = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        result = verify(checkpoint, Path(args.public_key).read_bytes())
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["valid"] else 1)
    checkpoint = make_checkpoint()
    if args.key:
        checkpoint = sign(checkpoint, Path(args.key).read_bytes(), args.signer)
    Path(args.output).write_text(json.dumps(checkpoint, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(checkpoint, indent=2))


if __name__ == "__main__":
    main()
