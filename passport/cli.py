#!/usr/bin/env python3
"""Agent Passport CLI: create, show, verify and generate a badge."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, create_passport, promoted_trust_level, validate_passport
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
    args = parser.parse_args(); args.func(args)


if __name__ == "__main__":
    main()
