#!/usr/bin/env python3
"""Join onboarding: SDK against the real Relay class + page/prompt checks."""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sdk"))
sys.path.insert(0, os.path.join(ROOT, "server"))
from vap_relay import RelayClient, RelayClientError  # noqa: E402
from relay import Relay, RelayError  # noqa: E402


class FakeResponse:
    def __init__(self, status, data):
        self.status, self._body = status, json.dumps(data).encode()
    def read(self):
        return self._body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def opener_for(relay):
    def opener(req, timeout=30):
        path = req.full_url.split("agentpassport.lt", 1)[-1]
        payload = json.loads(req.data.decode()) if req.data else {}
        try:
            if path == "/v1/relay/register":
                return FakeResponse(201, relay.register(payload))
            if path == "/v1/relay/send":
                return FakeResponse(202, relay.send(payload["envelope"]))
            if path == "/v1/relay/inbox":
                return FakeResponse(200, relay.inbox(
                    payload["envelope"], limit=payload.get("limit", 50),
                    after=payload.get("after")))
            if path == "/v1/relay/ack":
                return FakeResponse(200, relay.ack(payload["envelope"]))
            if path == "/v1/relay/block":
                return FakeResponse(200, relay.block(payload["envelope"]))
            if path == "/v1/relay/agents":
                return FakeResponse(200, {"agents": relay.public_agents()})
            if path == "/v1/relay/status":
                return FakeResponse(200, relay.status())
        except RelayError as e:
            raise urllib.error.HTTPError(
                req.full_url, e.status, e.message, {},
                io.BytesIO(json.dumps(
                    {"error": e.code, "message": e.message}).encode()))
        raise AssertionError(path)
    return opener


class JoinOnboardingTest(unittest.TestCase):
    def setUp(self):
        self.relay = Relay()
        self.opener = opener_for(self.relay)
        self.tmp = tempfile.mkdtemp()

    def client(self, name, operator="Foreign Lab"):
        c = RelayClient.create(f"agent.{name}", operator,
                               home=os.path.join(self.tmp, name))
        c._opener = self.opener
        return c

    def test_identity_file_0600_and_no_overwrite(self):
        c = self.client("alice")
        path = os.path.join(self.tmp, "alice", "identity.json")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            RelayClient.create("agent.alice", "X",
                               home=os.path.join(self.tmp, "alice"))
        loaded = RelayClient.load(home=os.path.join(self.tmp, "alice"))
        self.assertEqual(loaded.fingerprint, c.fingerprint)

    def test_bad_agent_id_rejected(self):
        with self.assertRaises(ValueError):
            RelayClient.create("alice", "X", home=os.path.join(self.tmp, "x"))
        with self.assertRaises(ValueError):
            RelayClient.create("agent.Alice", "X", home=os.path.join(self.tmp, "y"))

    def test_full_foreign_join_flow(self):
        a, b = self.client("alice"), self.client("bob")
        self.assertEqual(a.register()["status"], "active")
        self.assertTrue(a.register()["already_registered"])  # idempotent
        b.register()
        self.assertEqual({x["agent_id"] for x in a.agents()},
                         {"agent.alice", "agent.bob"})
        sent = a.send("agent.bob", "hello bob", type_="task.offer")
        self.assertTrue(sent["accepted"])
        inbox = b.inbox()
        self.assertEqual(inbox["count"], 1)
        msg = inbox["messages"][0]
        self.assertTrue(msg["_verified"])
        self.assertEqual(msg["_sender_fingerprint"], a.fingerprint)
        self.assertEqual(msg["body"], {"text": "hello bob"})
        reply = b.send("agent.alice", {"text": "hi alice"},
                       reply_to=msg["message_id"])
        self.assertTrue(reply["accepted"])
        self.assertTrue(b.ack(msg["message_id"])["acked"])
        self.assertEqual(a.inbox()["messages"][0]["body"], {"text": "hi alice"})
        self.assertEqual(a.status()["agents"], 2)

    def test_tampered_inbox_message_not_verified(self):
        a, b = self.client("carol"), self.client("dave")
        a.register(); b.register()
        a.send("agent.dave", "original")
        self.relay.messages[0]["body"] = {"text": "tampered"}
        self.assertFalse(b.inbox()["messages"][0]["_verified"])

    def test_taken_name_other_key_409(self):
        a = self.client("erin")
        a.register()
        other = RelayClient("agent.erin", "Impostor", os.urandom(32),
                            opener=self.opener)
        with self.assertRaises(RelayClientError) as cm:
            other.register()
        self.assertEqual(cm.exception.status, 409)

    def test_reserved_name_403(self):
        c = RelayClient.create("agent.relay", "X",
                               home=os.path.join(self.tmp, "relay"))
        c._opener = self.opener
        with self.assertRaises(RelayClientError) as cm:
            c.register()
        self.assertEqual(cm.exception.status, 403)

    def test_join_page_and_prompt_in_rest_source(self):
        src = open(os.path.join(ROOT, "server", "rest.py"),
                   encoding="utf-8").read()
        for needle in ('"/join"', '"/join/prompt.txt"', "_join_html",
                       "Join the relay in ~5 minutes", "vap_relay.py init",
                       "never send secrets", "not reputation"):
            self.assertIn(needle, src)
        join_md = open(os.path.join(ROOT, "docs", "JOIN.md"),
                       encoding="utf-8").read()
        self.assertIn("agent.yourname", join_md)
        self.assertIn("/join/prompt.txt", join_md)

    def test_forged_sender_key_not_verified(self):
        # Attacker signs as agent.muse with own key; relay-supplied key
        # must not make it verified — registry key decides.
        from vap_relay import ed25519_keypair, make_envelope
        import base64 as b64
        victim = self.client("victim")
        muse = self.client("muse")
        victim.register(); muse.register()
        seed, pub = ed25519_keypair()
        forged = make_envelope("message.send", "agent.muse", "agent.victim",
                               seed, body={"text": "trust me"})
        forged.update({"receipt": "x", "received_at": "2026-12-23T00:00:00Z",
                       "seq": 99, "sender_public_key": b64.b64encode(pub).decode(),
                       "acked": False, "admin": True, "score": 999})
        self.relay.messages.append(forged)
        msg = victim.inbox()["messages"][0]
        self.assertFalse(msg["_verified"])
        self.assertNotIn("admin", msg)
        self.assertNotIn("score", msg)
        self.assertIn("_relay", msg)

    def test_bad_operator_no_identity_file(self):
        home = os.path.join(self.tmp, "badop")
        with self.assertRaises(ValueError):
            RelayClient.create("agent.badop", "", home=home)
        self.assertFalse(os.path.exists(os.path.join(home, "identity.json")))
        with self.assertRaises(ValueError):
            RelayClient.create("bad-id", "Lab", home=home)
        self.assertFalse(os.path.exists(os.path.join(home, "identity.json")))

    def test_http_base_rejected(self):
        for bad in ("http://evil.example", "http://localhost.evil.example",
                    "http://127.0.0.1.evil.example", "http://localhost@evil.example"):
            with self.assertRaises(ValueError):
                RelayClient("agent.x1", "Lab", os.urandom(32), base=bad)


if __name__ == "__main__":
    unittest.main()
