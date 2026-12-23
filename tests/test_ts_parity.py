"""Issue #11: TypeScript SDK reputation/badge parity with Python.

Same ledger fixture, same fixed `now`: sdk/typescript/vap.ts reputation(),
badge() and badgeSvg() must produce byte-identical output to
passport/passport.py reputation() and registry/badge.py. Any drift in
weights, decay, collusion dampening or rounding fails loudly here.

Requires Node >= 22.6 (type stripping) on PATH. The CI workflow change
that installs Node 24 could not be pushed by the GitHub App (no
workflows permission, 403), so until that lands the test skips on
runners whose preinstalled Node is older instead of failing CI.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
sys.path.insert(0, str(ROOT))
from passport import reputation  # noqa: E402
from registry.badge import svg as badge_svg  # noqa: E402

NOW = "2026-12-24T00:00:00Z"
PASSPORTS = {
    "agent.verifier-a": {"trust_level": "trusted"},
    "agent.verifier-b": {"trust_level": "verified"},
    "agent.verifier-c": {"trust_level": "unverified"},
}


def entry(worker, verifier, outcome, ts, complexity=3, quality=0.9,
          on_time=True):
    return {"type": "task_outcome", "worker": worker, "verifier": verifier,
            "outcome": outcome, "timestamp": ts, "complexity": complexity,
            "quality": quality, "on_time": on_time}


# Fixture exercises: trusted/verified/unverified verifier weights, decay,
# late delivery, failed + verification_rejected penalties, reciprocal
# dampening (agent.worker verifies agent.verifier-b back within 7 days).
FIXTURE = [
    entry("agent.worker", "agent.verifier-a", "verified",
          "2026-12-20T00:00:00Z", complexity=4, quality=0.9),
    entry("agent.worker", "agent.verifier-b", "verified",
          "2026-12-21T00:00:00Z", complexity=5, quality=0.85),
    entry("agent.verifier-b", "agent.worker", "verified",
          "2026-12-22T00:00:00Z", complexity=2, quality=1.0),
    entry("agent.worker", "agent.verifier-c", "verified",
          "2026-11-01T00:00:00Z", complexity=3, quality=0.7, on_time=False),
    entry("agent.worker", "agent.verifier-a", "failed",
          "2026-12-10T00:00:00Z", complexity=2),
    entry("agent.worker", "agent.verifier-b", "verification_rejected",
          "2026-12-05T00:00:00Z", complexity=1),
    entry("agent.worker", "agent.verifier-a", "verified",
          "2026-06-01T00:00:00Z", complexity=5, quality=1.0),
    entry("agent.other", "agent.verifier-a", "verified",
          "2026-12-23T00:00:00Z", complexity=3, quality=0.95),
    # Collusion-flagged pair: x and y verify each other 3x, >=60% share,
    # so the x0.1 flagged-pair dampening and collusion_flags are exercised.
    entry("agent.x", "agent.y", "verified", "2026-12-20T00:00:00Z"),
    entry("agent.x", "agent.y", "verified", "2026-12-21T00:00:00Z"),
    entry("agent.x", "agent.y", "verified", "2026-12-22T00:00:00Z",
          quality=None),
    entry("agent.y", "agent.x", "verified", "2026-12-20T00:00:00Z"),
    entry("agent.y", "agent.x", "verified", "2026-12-21T00:00:00Z"),
    entry("agent.y", "agent.x", "verified", "2026-12-22T00:00:00Z"),
    entry("agent.x", "agent.verifier-a", "verified",
          "2026-12-23T00:00:00Z"),
    # Future timestamp: age clamps to 0 in both implementations.
    entry("agent.x", "agent.verifier-b", "verified",
          "2027-01-15T00:00:00Z"),
]


def python_badge(entries, agent_id):
    rep = reputation(entries, agent_id, PASSPORTS, now=NOW)
    verified = sum(1 for e in entries if e["type"] == "task_outcome"
                   and e["worker"] == agent_id and e["outcome"] == "verified")
    return {"schema": "velora.reputation-badge/1", "agent_id": agent_id,
            "level": rep["level"], "score": rep["score"],
            "confidence": rep["confidence"], "verified_tasks": verified,
            "source": "registry/ledger.jsonl"}


def _node_supports_type_stripping():
    node = shutil.which("node")
    if not node:
        return False
    try:
        out = subprocess.run([node, "--version"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
        major, minor = (int(p) for p in out.lstrip("v").split(".")[:2])
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return (major, minor) >= (22, 6)


@unittest.skipUnless(_node_supports_type_stripping(),
                     "node >= 22.6 required for TS type stripping")
class TsParityTest(unittest.TestCase):
    def run_ts(self, agent_id):
        script = (
            f'import {{ reputation, badge, badgeSvg }} from '
            f'"{ROOT}/sdk/typescript/vap.ts";\n'
            'import { readFileSync } from "node:fs";\n'
            'const input = JSON.parse(readFileSync(process.argv[2], "utf8"));\n'
            'const rep = reputation(input.entries, input.agent_id, '
            'input.passports, input.now);\n'
            'const b = badge(input.entries, input.agent_id, '
            'input.passports, input.now);\n'
            'console.log(JSON.stringify({ reputation: rep, badge: b, '
            'svg: badgeSvg(b) }));\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            script_path = Path(tmp) / "parity.mjs"
            input_path = Path(tmp) / "input.json"
            script_path.write_text(script, encoding="utf-8")
            input_path.write_text(json.dumps({
                "entries": FIXTURE, "agent_id": agent_id,
                "passports": PASSPORTS, "now": NOW}), encoding="utf-8")
            proc = subprocess.run(
                ["node", str(script_path), str(input_path)],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0,
                         f"node failed:\n{proc.stdout}\n{proc.stderr}")
        return json.loads(proc.stdout)

    def test_reputation_and_badge_parity(self):
        for agent_id in ("agent.worker", "agent.other", "agent.newcomer",
                         "agent.x", "agent.y"):
            with self.subTest(agent_id=agent_id):
                ts = self.run_ts(agent_id)
                py_rep = reputation(FIXTURE, agent_id, PASSPORTS, now=NOW)
                self.assertEqual(ts["reputation"], py_rep,
                                 "TS/Python reputation drift")
                py_badge = python_badge(FIXTURE, agent_id)
                self.assertEqual(ts["badge"], py_badge,
                                 "TS/Python badge drift")
                self.assertEqual(ts["svg"], badge_svg(py_badge),
                                 "TS/Python badge SVG drift")


if __name__ == "__main__":
    unittest.main()
