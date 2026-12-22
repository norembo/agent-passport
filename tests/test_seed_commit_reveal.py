import hashlib, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "passport"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from assign import (assign_verifier, assignment_seed, audit_seed,
                    commitment_for_nonce, derive_nonce)
from passport import Ledger

CANDS = [{"agent_id": f"agent.{c}", "score": 80, "verified_tasks": 5}
         for c in "abcd"]

class TestSeedCommitReveal(unittest.TestCase):
    def test_same_public_inputs_different_nonce_different_seed(self):
        # The Bloqarl flaw: v1 seed is computable from public data alone.
        v1 = assignment_seed("task-1", "root", "res")
        self.assertEqual(v1, hashlib.sha256(b"task-1:root:res").hexdigest())
        s1 = assignment_seed("task-1", "root", "res", nonce="n1",
                             worker="agent.w")
        s2 = assignment_seed("task-1", "root", "res", nonce="n2",
                             worker="agent.w")
        self.assertNotEqual(s1, s2)
        self.assertNotIn(v1, (s1, s2))
        # Mutable public inputs do not re-roll a revealed-nonce assignment.
        self.assertEqual(s1, assignment_seed("task-1", "other-root", "res",
                                             nonce="n1", worker="agent.w"))

    def test_recompute_with_revealed_nonce_matches(self):
        nonce = derive_nonce("server-secret", "assign-v2:task-1:agent.w::res")
        assigned, seed, ranked = assign_verifier(
            "task-1", "agent.w", CANDS, "root", "res", nonce=nonce)
        material = f"assign-v2:task-1:agent.w::res:{nonce}"
        self.assertEqual(seed, hashlib.sha256(material.encode()).hexdigest())
        self.assertEqual(commitment_for_nonce(nonce),
                         hashlib.sha256(f"seed-commitment:{nonce}".encode()).hexdigest())
        expect = sorted((c["agent_id"] for c in CANDS),
                        key=lambda a: hashlib.sha256(f"{seed}:{a}".encode()).hexdigest())
        self.assertEqual(ranked, expect)
        self.assertEqual(assigned["agent_id"], expect[0])

    def test_audit_seed_unpredictable_and_recomputable(self):
        self.assertNotEqual(audit_seed("epoch", "", "n1"),
                            audit_seed("epoch", "", "n2"))
        self.assertEqual(audit_seed("epoch", "", "n1"),
                         hashlib.sha256(b"audit-seed-v2:epoch::n1").hexdigest())
        self.assertEqual(audit_seed("epoch", "root"), "epoch")  # legacy v1

    def test_endpoint_stable_no_reroll_and_preview_hides_nonce(self):
        tmp = tempfile.TemporaryDirectory()
        ledger = Ledger.genesis()
        ledger.append_outcome("task-old", "agent.muse", "agent.hermes",
                              "demo", "verified", complexity=3)
        for i in range(3):
            ledger.append_outcome(f"task-aud-{i}", "agent.chatgpt",
                                  "agent.hermes", "demo", "verified", complexity=5)
        path = Path(tmp.name) / "ledger.jsonl"
        path.write_text(ledger.to_jsonl())
        os.environ["VELORA_LEDGER_PATH"] = str(path)
        os.environ.pop("AGENT_PASSPORT_SEED_SECRET", None)
        from rest import VAPApplication
        app = VAPApplication()
        try:
            q = {"task_id": ["task-x"], "worker": ["agent.muse"],
                 "result_hash": ["abc"]}
            c1, b1 = app.dispatch("GET", "/v1/assign-verifier", q, {})
            c2, b2 = app.dispatch("GET", "/v1/assign-verifier", q, {})
            self.assertEqual((c1, c2), (200, 200), b1)
            # Re-calling cannot shop for a different verifier/nonce.
            self.assertEqual(b1["assigned_verifier"], b2["assigned_verifier"])
            self.assertEqual(b1["seed_nonce_reveal"], b2["seed_nonce_reveal"])
            self.assertEqual(b1["seed_commitment"],
                             commitment_for_nonce(b1["seed_nonce_reveal"]))
            self.assertEqual(b1["seed"], assignment_seed(
                "task-x", b1["ledger_root"], "abc",
                nonce=b1["seed_nonce_reveal"], worker="agent.muse"))
            # Preview publishes commitment only, never the nonce, and is
            # labelled hypothetical; opening reveals the same commitment.
            code, prev = app.dispatch("GET", "/v1/audit/sample",
                                      {"rate": ["1.0"], "seed": ["epoch-9"]}, {})
            self.assertEqual(code, 200, prev)
            self.assertTrue(prev["preview_only"])
            self.assertNotIn("seed_nonce_reveal", prev)
            code, opened = app.dispatch("POST", "/v1/audit/sample", {},
                                        {"rate": 1.0, "seed": "epoch-9", "limit": 1})
            self.assertEqual(code, 201, opened)
            self.assertEqual(opened["seed_commitment"], prev["seed_commitment"])
            self.assertEqual(opened["seed"],
                             audit_seed("epoch-9", "", opened["seed_nonce_reveal"]))
            self.assertEqual(opened["seed_commitment"],
                             commitment_for_nonce(opened["seed_nonce_reveal"]))
        finally:
            app.close(); os.environ.pop("VELORA_LEDGER_PATH", None); tmp.cleanup()

if __name__ == "__main__":
    unittest.main()
