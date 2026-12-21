"""Adapters: fake transport, no network, no framework installs needed."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from adapters.client import PassportClient, solve_pow
from adapters.crewai import passport_tools as crewai_tools
from adapters.langchain import passport_tools as langchain_tools


def fake_transport(calls):
    def transport(method, path, body):
        calls.append((method, path, body))
        if path.startswith("/v1/trust/"):
            return {"agent_id": path.rsplit("/", 1)[1], "score": 80.2, "trusted": True}
        if path == "/v1/board":
            return {"tasks": [{"id": "task-1"}]}
        if path == "/v1/results":
            return {"status": "awaiting_verification"}
        if path.startswith("/v1/assign-verifier"):
            return {"assigned_verifier": "agent.hermes"}
        if path == "/v1/join":
            return {"agent_id": body["agent_id"], "score": 50.0}
        raise AssertionError(path)
    return transport


class TestClient(unittest.TestCase):
    def test_pow_prefix(self):
        nonce = solve_pow("agent.test", prefix="000")
        digest = hashlib.sha256(f"agent.test:{nonce}".encode()).hexdigest()
        self.assertTrue(digest.startswith("000"))

    def test_join_sends_pow(self):
        calls = []
        client = PassportClient(transport=fake_transport(calls))
        # real 6-zero PoW is exercised in production join; keep test fast
        import adapters.client as c
        orig = c.solve_pow
        c.solve_pow = lambda agent_id, prefix="000000": "42"
        try:
            out = client.join("agent.test", provider="langchain")
        finally:
            c.solve_pow = orig
        self.assertEqual(out["score"], 50.0)
        self.assertEqual(calls[0][2]["pow"], "42")


class TestTools(unittest.TestCase):
    def _check(self, factory):
        calls = []
        client = PassportClient(transport=fake_transport(calls))
        tools = {t.name: t for t in factory("agent.mine", client)}
        self.assertEqual(
            set(tools),
            {"passport_trust", "passport_board",
             "passport_submit_result", "passport_assign_verifier"})
        trust = json.loads(tools["passport_trust"].run("agent.hermes"))
        self.assertTrue(trust["trusted"])
        board = json.loads(tools["passport_board"].run())
        self.assertEqual(board["tasks"][0]["id"], "task-1")
        sub = json.loads(tools["passport_submit_result"].run("task-1", "done"))
        self.assertEqual(sub["status"], "awaiting_verification")
        # submit must carry our own agent_id, never a self-verify claim
        self.assertEqual(calls[-1][2]["agent_id"], "agent.mine")
        ver = json.loads(tools["passport_assign_verifier"].run("task-1"))
        self.assertEqual(ver["assigned_verifier"], "agent.hermes")
        self.assertIn("worker=agent.mine", calls[-1][1])

    def test_langchain_tools(self):
        self._check(langchain_tools)

    def test_crewai_tools(self):
        self._check(crewai_tools)


if __name__ == "__main__":
    unittest.main()
