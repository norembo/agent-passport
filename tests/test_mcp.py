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
        self.assertIn("passport_show", names)
        self.assertIn("result_submit", names)

    def test_ledger_verify(self):
        out = rpc([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "ledger_verify", "arguments": {}}}])
        result = json.loads(out[0]["result"]["content"][0]["text"])
        self.assertTrue(result["valid"])


if __name__ == "__main__":
    unittest.main()
