"""Regression tests for public registry reputation integrity and private reads."""
import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "passport"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from passport import Ledger, create_passport
from rest import VAPApplication
from vap import make, sign_ed25519


def identity(agent_id):
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    agent = {
        "id": agent_id,
        "name": agent_id,
        "version": "1.1.0",
        "capabilities": ["echo"],
        "protocol_versions": ["1.0"],
        "public_key": public_pem,
        "status": "active",
        "availability": "online",
    }
    return private_pem, agent


def auth_header(agent_id, private_pem, resource, resource_id):
    message = make("resource.read", agent_id, "agent.velora",
                   resource=resource, resource_id=resource_id)
    signed = sign_ed25519(message, private_pem)
    encoded = base64.b64encode(
        json.dumps(signed, separators=(",", ":")).encode()
    ).decode()
    return {"X-VELORA-Auth": encoded}


class PublicRegistrySecurityTests(unittest.TestCase):
    def setUp(self):
        self.app = VAPApplication(require_signatures=False)
        self.owner_key, self.owner = identity("agent.owner")
        self.other_key, self.other = identity("agent.other")
        for agent in (self.owner, self.other):
            status, _ = self.app.dispatch("POST", "/v1/agents", {}, {"agent": agent})
            self.assertEqual(status, 201)
        status, _ = self.app.dispatch("POST", "/v1/tasks", {}, {
            "task": {
                "id": "task-private-1",
                "action": "echo",
                "created_by": "agent.owner",
                "input": {"private": "customer data"},
            }
        })
        self.assertEqual(status, 201)

    def tearDown(self):
        self.app.close()

    def test_public_agent_metadata_uses_allowlist(self):
        public = self.app._public_agent({
            "id": "agent.owner",
            "name": "Owner",
            "public_key": "public-key",
            "api_token": "must-not-leak",
            "runtime_state": {"secret": "must-not-leak"},
        })
        self.assertEqual(public["id"], "agent.owner")
        self.assertNotIn("api_token", public)
        self.assertNotIn("runtime_state", public)

    def test_task_list_requires_signed_read_authorization(self):
        status, body = self.app.dispatch("GET", "/v1/tasks", {}, {})
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_task_list_is_scoped_to_authenticated_agent(self):
        headers = auth_header("agent.owner", self.owner_key, "tasks", "*")
        status, body = self.app.dispatch("GET", "/v1/tasks", {}, {}, headers)
        self.assertEqual(status, 200)
        self.assertEqual([task["id"] for task in body["tasks"]], ["task-private-1"])

        other_headers = auth_header("agent.other", self.other_key, "tasks", "*")
        status, body = self.app.dispatch("GET", "/v1/tasks", {}, {}, other_headers)
        self.assertEqual(status, 200)
        self.assertEqual(body["tasks"], [])

    def test_task_list_pagination_is_bounded(self):
        status, _ = self.app.dispatch("POST", "/v1/tasks", {}, {
            "task": {
                "id": "task-private-2",
                "action": "echo",
                "created_by": "agent.owner",
                "input": {"value": 2},
            }
        })
        self.assertEqual(status, 201)
        headers = auth_header("agent.owner", self.owner_key, "tasks", "*")
        status, body = self.app.dispatch(
            "GET", "/v1/tasks", {"limit": ["1"], "offset": ["1"]}, {}, headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["limit"], 1)
        self.assertEqual(len(body["tasks"]), 1)
        self.assertEqual(body["tasks"][0]["id"], "task-private-2")

    def test_task_detail_requires_owner_or_assigned_worker(self):
        status, _ = self.app.dispatch("GET", "/v1/tasks/task-private-1", {}, {},
                                      auth_header("agent.other", self.other_key,
                                                  "task", "task-private-1"))
        self.assertEqual(status, 403)
        status, body = self.app.dispatch("GET", "/v1/tasks/task-private-1", {}, {},
                                         auth_header("agent.owner", self.owner_key,
                                                     "task", "task-private-1"))
        self.assertEqual(status, 200)
        self.assertEqual(body["task"]["id"], "task-private-1")

    def test_read_nonce_cannot_be_replayed(self):
        headers = auth_header("agent.owner", self.owner_key, "tasks", "*")
        self.assertEqual(self.app.dispatch("GET", "/v1/tasks", {}, {}, headers)[0], 200)
        self.assertEqual(self.app.dispatch("GET", "/v1/tasks", {}, {}, headers)[0], 401)

    def test_passport_api_fails_closed_on_tampered_ledger(self):
        import rest
        original_path = rest.PASSPORT_PATH
        try:
            with tempfile.TemporaryDirectory() as tmp:
                passport_dir = Path(tmp) / "passports"
                passport_dir.mkdir()
                rest.PASSPORT_PATH = passport_dir
                passport = create_passport("agent.owner", "Owner", "tests", ["echo"])
                (passport_dir / "agent.owner.json").write_text(
                    json.dumps(passport), encoding="utf-8"
                )
                ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
                entry = dict(ledger.entries[0])
                entry["evidence"] = {"note": "tampered"}
                ledger_path = Path(tmp) / "ledger.jsonl"
                ledger_path.write_text(
                    ledger.to_jsonl() + json.dumps(entry) + "\n", encoding="utf-8"
                )
                status, body = self.app.dispatch(
                    "GET", "/v1/passports/agent.owner", {}, {}
                )
                self.assertEqual(status, 503)
                self.assertEqual(body["error"], "reputation_unavailable")
        finally:
            rest.PASSPORT_PATH = original_path


    def test_public_ledger_verify_endpoint_reports_valid_chain(self):
        import rest
        original_path = rest.PASSPORT_PATH
        try:
            with tempfile.TemporaryDirectory() as tmp:
                passport_dir = Path(tmp) / "passports"
                passport_dir.mkdir()
                rest.PASSPORT_PATH = passport_dir
                ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
                (Path(tmp) / "ledger.jsonl").write_text(
                    ledger.to_jsonl(), encoding="utf-8"
                )
                status, body = self.app.dispatch("GET", "/v1/ledger/verify", {}, {})
                self.assertEqual(status, 200)
                self.assertTrue(body["valid"])
                self.assertEqual(body["entry_count"], 1)
        finally:
            rest.PASSPORT_PATH = original_path

    def test_public_badge_is_svg_and_uses_verified_ledger(self):
        import rest
        original_path = rest.PASSPORT_PATH
        try:
            with tempfile.TemporaryDirectory() as tmp:
                passport_dir = Path(tmp) / "passports"
                passport_dir.mkdir()
                rest.PASSPORT_PATH = passport_dir
                passport = create_passport("agent.owner", "Owner", "tests", ["echo"])
                (passport_dir / "agent.owner.json").write_text(
                    json.dumps(passport), encoding="utf-8"
                )
                ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
                (Path(tmp) / "ledger.jsonl").write_text(
                    ledger.to_jsonl(), encoding="utf-8"
                )
                status, body = self.app.dispatch(
                    "GET", "/v1/passports/agent.owner/badge.svg", {}, {}
                )
                self.assertEqual(status, 200)
                self.assertEqual(body["__content_type__"], "image/svg+xml; charset=utf-8")
                self.assertIn("<svg", body["__raw_body__"])
                self.assertIn("Agent Passport unverified", body["__raw_body__"])
        finally:
            rest.PASSPORT_PATH = original_path

    def test_public_passport_rejects_path_traversal(self):
        status, body = self.app.dispatch(
            "GET", "/v1/passports/../../etc/passwd", {}, {}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")

    def test_public_badge_rejects_path_traversal(self):
        status, body = self.app.dispatch(
            "GET", "/v1/passports/../../etc/passwd/badge.svg", {}, {}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")


    def _issue_enrollment_token(self, app):
        app.enrollment_admin_token = "test-admin-secret"
        status, body = app.dispatch(
            "POST", "/v1/enrollment-tokens", {},
            {"expires_in_seconds": 3600},
            {"Authorization": "Bearer test-admin-secret"},
        )
        self.assertEqual(status, 201)
        self.assertTrue(body["single_use"])
        return body["token"]

    def test_enrollment_token_is_single_use_and_requires_signed_proof(self):
        app = VAPApplication(require_signatures=True)
        try:
            token = self._issue_enrollment_token(app)
            private_key, agent = identity("agent.enrolled")
            message = make("agent.register", agent["id"], "agent.velora", agent=agent)
            signed = sign_ed25519(message, private_key)
            status, body = app.dispatch(
                "POST", "/v1/agents", {}, {"agent": agent, "message": signed},
                {"Authorization": "Bearer " + token},
            )
            self.assertEqual(status, 201)
            self.assertEqual(body["agent"]["id"], "agent.enrolled")

            _, second_agent = identity("agent.second")
            second_private, second_agent = identity("agent.second")
            second_message = make("agent.register", second_agent["id"], "agent.velora",
                                  agent=second_agent)
            second_signed = sign_ed25519(second_message, second_private)
            status, body = app.dispatch(
                "POST", "/v1/agents", {},
                {"agent": second_agent, "message": second_signed},
                {"Authorization": "Bearer " + token},
            )
            self.assertEqual(status, 401)
        finally:
            app.close()

    def test_invalid_registration_signature_does_not_consume_token(self):
        app = VAPApplication(require_signatures=True)
        try:
            token = self._issue_enrollment_token(app)
            private_key, agent = identity("agent.signature-check")
            message = make("agent.register", agent["id"], "agent.velora", agent=agent)
            signed = sign_ed25519(message, private_key)
            signed["signature"] = "invalid"
            headers = {"Authorization": "Bearer " + token}
            status, _ = app.dispatch(
                "POST", "/v1/agents", {}, {"agent": agent, "message": signed}, headers
            )
            self.assertEqual(status, 401)
            valid = sign_ed25519(message, private_key)
            status, _ = app.dispatch(
                "POST", "/v1/agents", {}, {"agent": agent, "message": valid}, headers
            )
            self.assertEqual(status, 201)
        finally:
            app.close()

    def test_enrollment_token_issuance_requires_admin_secret(self):
        app = VAPApplication(require_signatures=True)
        try:
            app.enrollment_admin_token = "test-admin-secret"
            status, body = app.dispatch(
                "POST", "/v1/enrollment-tokens", {}, {"expires_in_seconds": 3600}, {}
            )
            self.assertEqual(status, 401)
            self.assertEqual(body["error"], "unauthorized")
        finally:
            app.close()


if __name__ == "__main__":
    unittest.main()
