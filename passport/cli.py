#!/usr/bin/env python3
"""Agent Passport CLI: create, show, verify and generate a badge."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, create_passport, promoted_trust_level, revoke_passport_key, rotate_passport_key, validate_passport
from registry.badge import build as build_badge


def cmd_create(args):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise SystemExit("cryptography required: pip install -r requirements.txt") from exc
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = private.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    passport = create_passport(args.agent_id, args.name, args.provider,
        args.capability, framework=args.framework, public_key=public_pem,
        key_algorithm="ed25519")
    passport["key_history"] = [{"key_id": "key-1", "algorithm": "ed25519",
        "key": public_pem, "status": "active", "created_at": passport["created_at"]}]
    errors = validate_passport(passport)
    if errors: raise SystemExit("invalid passport: " + "; ".join(errors))
    output = Path(args.output)
    key_output = Path(args.key_output)
    output.parent.mkdir(parents=True, exist_ok=True)
    key_output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(passport, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    key_output.write_bytes(private_pem)
    key_output.chmod(0o600)
    print(json.dumps({"passport": str(output), "private_key": str(key_output),
                      "agent_id": args.agent_id, "trust_level": "unverified"}, indent=2))


def load(path):
    """Priima failo kelią arba agent_id (ieško registry/passports/)."""
    p = Path(path)
    if not p.exists():
        candidate = ROOT / "registry" / "passports" / f"{path}.json"
        if candidate.exists():
            p = candidate
        else:
            raise SystemExit(f"passport nerastas: {path} (nei failas, nei registry/passports/{path}.json)")
    return json.loads(p.read_text(encoding="utf-8"))


def cmd_show(args):
    print(json.dumps(load(args.passport), ensure_ascii=False, indent=2))


def cmd_verify(args):
    passport = load(args.passport)
    errors = validate_passport(passport)
    print(json.dumps({"valid": not errors, "errors": errors}, ensure_ascii=False, indent=2))
    if errors: raise SystemExit(1)


def _ledger_append(event_type, agent_id, key_id, new_key_id=None, reason=None):
    path = ROOT / "registry" / "ledger.jsonl"
    # Local operator CLI: filesystem access to the registry is the
    # authority here, so unauthenticated writes are explicit. Network
    # callers must use signed operator authorizations instead (F-02).
    ledger = Ledger.from_jsonl(path.read_text(encoding="utf-8"),
                               allow_unauthenticated_writes=True) \
        if path.exists() else Ledger(allow_unauthenticated_writes=True)
    entry = ledger.append_key_event(event_type, agent_id, key_id, new_key_id, reason)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def cmd_rotate(args):
    passport = load(args.passport)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    old_key_id = next((k["key_id"] for k in passport.get("key_history", [])
                       if k.get("status") == "active"), "legacy")
    rotate_passport_key(passport, args.key_id, public_pem)
    Path(args.output).write_text(json.dumps(passport, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    key_path = Path(args.key_output)
    key_path.write_bytes(private_pem); key_path.chmod(0o600)
    entry = _ledger_append("key.rotate", passport["agent_id"], old_key_id, args.key_id, args.reason)
    print(json.dumps({"rotated": passport["agent_id"], "old_key_id": old_key_id,
                      "new_key_id": args.key_id, "ledger_index": entry["index"],
                      "reputation_preserved": True}, indent=2))


def cmd_revoke(args):
    passport = load(args.passport)
    revoke_passport_key(passport, args.key_id)
    Path(args.output).write_text(json.dumps(passport, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    entry = _ledger_append("key.revoke", passport["agent_id"], args.key_id, None, args.reason)
    print(json.dumps({"revoked": passport["agent_id"], "key_id": args.key_id,
                      "ledger_index": entry["index"]}, indent=2))


def cmd_badge(args):
    print(json.dumps(build_badge(args.agent_id), ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(prog="vap passport")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("agent_id")
    create.add_argument("--name", required=True)
    create.add_argument("--provider", required=True)
    create.add_argument("--capability", action="append", required=True)
    create.add_argument("--framework", default=None)
    create.add_argument("--output", default="passport.json")
    create.add_argument("--key-output", default="agent-key.pem")
    create.set_defaults(func=cmd_create)
    show = sub.add_parser("show"); show.add_argument("passport"); show.set_defaults(func=cmd_show)
    verify = sub.add_parser("verify"); verify.add_argument("passport"); verify.set_defaults(func=cmd_verify)
    badge = sub.add_parser("badge"); badge.add_argument("agent_id"); badge.set_defaults(func=cmd_badge)
    rotate = sub.add_parser("rotate"); rotate.add_argument("passport"); rotate.add_argument("--key-id", required=True); rotate.add_argument("--output", default="passport.json"); rotate.add_argument("--key-output", default="agent-key.pem"); rotate.add_argument("--reason", default=None); rotate.set_defaults(func=cmd_rotate)
    revoke = sub.add_parser("revoke"); revoke.add_argument("passport"); revoke.add_argument("--key-id", required=True); revoke.add_argument("--output", default="passport.json"); revoke.add_argument("--reason", default=None); revoke.set_defaults(func=cmd_revoke)
    args = parser.parse_args(); args.func(args)


if __name__ == "__main__":
    main()
