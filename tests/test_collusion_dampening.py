import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, reputation


def build(reciprocal):
    ledger = Ledger.genesis("2026-12-01T00:00:00Z", allow_unauthenticated_writes=True)
    for i in range(3):
        ledger.append_outcome(f"task-a-{i}", "agent.a", "agent.b", "check",
                              "verified", complexity=3, quality=1.0,
                              timestamp=f"2026-12-0{i+2}T00:00:00Z")
    if reciprocal:
        for i in range(3):
            ledger.append_outcome(f"task-b-{i}", "agent.b", "agent.a", "check",
                                  "verified", complexity=3, quality=1.0,
                                  timestamp=f"2026-12-0{i+2}T12:00:00Z")
    return ledger


class CollusionDampeningTest(unittest.TestCase):
    def test_reciprocal_verification_dampens_score(self):
        solo = reputation(build(False).entries, "agent.a", {})
        mutual = reputation(build(True).entries, "agent.a", {})
        self.assertLess(mutual["score"], solo["score"])
        self.assertGreater(mutual["collusion_adjusted_events"], 0)


if __name__ == "__main__":
    unittest.main()
