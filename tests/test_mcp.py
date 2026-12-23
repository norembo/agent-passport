import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def rpc(requests):
    proc = subprocess.run([sys.executable, str(ROOT / "mcp" / "server.py")],
                          input="\n".join(json.dumps(r) for r in requests),
                          capture_output=True, text=True, timeout=30)
    return [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]


class McpTest(unittest.TestCase):
    def test_initialize_and_tools(self):
        out = rpc([{"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}])
        self.assertEqual(out[0]["result"]["serverInfo"]["name"], "agent-passport")
        names = [t["name"] for t in out[1]["result"]["tools"]]
        self.assertIn("passport_create", names)
        self.assertIn("passport_show", names)
        self.assertIn("result_submit", names)
        create = next(t for t in out[1]["result"]["tools"]
                      if t["name"] == "passport_create")
        self.assertEqual(create["inputSchema"]["required"],
                         ["agent_id", "name", "provider", "capabilities"])
        self.assertEqual(
            create["inputSchema"]["properties"]["capabilities"]["type"],
            "array")

    def call(self, name, arguments):
        out = rpc([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}}])
        return json.loads(out[0]["result"]["content"][0]["text"])

    def test_passport_create_valid_json(self):
        result = self.call("passport_create", {
            "agent_id": "agent.newcomer", "name": "Newcomer",
            "provider": "example", "capabilities": ["check", " check ", "audit"]})
        self.assertTrue(result["created"])
        self.assertFalse(result["registered"])
        passport = result["passport"]
        self.assertEqual(passport["agent_id"], "agent.newcomer")
        self.assertEqual(passport["capabilities"], ["check", "audit"])
        self.assertEqual(passport["trust_level"], "unverified")
        self.assertEqual(passport["public_key"]["algorithm"], "none")
        sys.path.insert(0, str(ROOT / "passport"))
        from passport import validate_passport
        self.assertEqual(validate_passport(passport), [])

    def test_passport_create_rejects_existing_and_invalid(self):
        existing = self.call("passport_create", {
            "agent_id": "agent.hermes", "name": "Fake",
            "provider": "example", "capabilities": ["check"]})
        self.assertEqual(existing["error"], "already_exists")
        bad_id = self.call("passport_create", {
            "agent_id": "Hermes", "name": "Fake",
            "provider": "example", "capabilities": ["check"]})
        self.assertEqual(bad_id["error"], "invalid_input")
        empty_caps = self.call("passport_create", {
            "agent_id": "agent.newcomer", "name": "Newcomer",
            "provider": "example", "capabilities": []})
        self.assertEqual(empty_caps["error"], "invalid_input")
        for reserved in ("agent.openai", "agent.velora",
                         "agent.myliupalanga", "agent.system"):
            result = self.call("passport_create", {
                "agent_id": reserved, "name": "Fake",
                "provider": "example", "capabilities": ["check"]})
            self.assertEqual(result["error"], "already_exists", reserved)
        for bad in ({"agent_id": ["agent.x"], "name": "X",
                     "provider": "example", "capabilities": ["check"]},
                    {"agent_id": "agent.newcomer", "name": 123,
                     "provider": "example", "capabilities": ["check"]},
                    {"agent_id": "agent.newcomer", "name": "  ",
                     "provider": "example", "capabilities": ["check"]},
                    {"agent_id": "agent." + "x" * 42, "name": "X",
                     "provider": "example", "capabilities": ["check"]}):
            self.assertEqual(self.call("passport_create", bad)["error"],
                             "invalid_input", bad)

    def test_ledger_verify(self):
        out = rpc([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "ledger_verify", "arguments": {}}}])
        result = json.loads(out[0]["result"]["content"][0]["text"])
        self.assertTrue(result["valid"])


if __name__ == "__main__":
    unittest.main()
