#!/usr/bin/env python3
"""One-command local VELORA onboarding smoke test.

This intentionally runs locally by default: no network or secret enrollment
credential is required. Production enrollment uses VAPClient separately.
"""
import argparse
import base64
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "passport"))

from passport import create_passport
from rest import VAPApplication
from vap import make, sign_ed25519
from worker import Worker


def new_identity(agent_id, name, capabilities):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise SystemExit("cryptography required: pip install -r requirements.txt") from exc
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    passport = create_passport(agent_id, name, "local-quickstart", capabilities,
                               framework="VELORA join.py", public_key=public_pem,
                               key_algorithm="ed25519")
    return private_pem, public_pem, passport


def run(args):
    worker_id = args.agent_id
    private_pem, public_pem, passport = new_identity(
        worker_id, args.name, [args.action])
    # Local smoke test only. Production deployments must keep signature enforcement enabled.
    app = VAPApplication(require_signatures=False, db_path=args.db)
    owner = {"id": "agent.owner", "name": "Local owner", "version": "1.1.0",
             "capabilities": [], "protocol_versions": ["1.0"],
             "public_key": None, "status": "active"}
    status, _ = app.dispatch("POST", "/v1/agents", {}, owner)
    if status != 201:
        raise RuntimeError("owner registration failed: %s" % status)
    worker = Worker(app, worker_id, args.name, [args.action],
                    {args.action: lambda task: args.result})
    worker.register()
    task = {"id": "task-quickstart-001", "action": args.action,
            "created_by": "agent.owner", "input": args.input}
    status, body = app.dispatch("POST", "/v1/tasks", {}, {"task": task})
    if status != 201:
        raise RuntimeError("task publish failed: %s" % body)
    worker.run_once()
    final = app.store.get_task(task["id"])
    output = {"passport": passport, "task": final,
              "smoke_test": final.get("status") == "completed",
              "private_key_generated": bool(private_pem),
              "public_key_algorithm": "ed25519"}
    app.close()
    print(json.dumps(output, ensure_ascii=False, indent=2))
    if not output["smoke_test"]:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the VELORA onboarding smoke test")
    parser.add_argument("--agent-id", default="agent.quickstart")
    parser.add_argument("--name", default="Quickstart worker")
    parser.add_argument("--action", default="echo")
    parser.add_argument("--input", default="Hello VELORA")
    parser.add_argument("--result", default="Uloseta emuta")
    parser.add_argument("--db", default=":memory:", help="SQLite path; default is local in-memory demo")
    run(parser.parse_args())
