import copy, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "passport"))
from passport import (Ledger, create_passport, reputation,
                      promoted_trust_level, analyze_collusion,
                      validate_passport)

NOW = "2026-12-20T12:00:00Z"
PASS = {
    "agent.muse": {"agent_id": "agent.muse", "trust_level": "verified"},
    "agent.hermes": {"agent_id": "agent.hermes",
                     "trust_level": "unverified"},
    "agent.judge": {"agent_id": "agent.judge", "trust_level": "trusted"},
}


def ledger_with(outcomes, verifier="agent.judge", worker="agent.muse",
                complexity=2, timestamp=NOW):
    ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
    for i, outcome in enumerate(outcomes):
        ledger.append_outcome(f"task-{i}", worker, verifier, "translate",
                              outcome, complexity=complexity,
                              on_time=True, timestamp=timestamp)
    return ledger


class TestPassport(unittest.TestCase):
    def test_create_and_validate(self):
        p = create_passport("agent.muse", "Muse", "Meta", ["translate"])
        self.assertEqual(validate_passport(p), [])
        self.assertEqual(p["trust_level"], "unverified")
        self.assertEqual(p["status"], "active")

    def test_invalid_passport(self):
        p = create_passport("agent.muse", "Muse", "Meta", ["translate"])
        p["agent_id"] = "muse"
        p["trust_level"] = "super"
        p["public_key"] = {"algorithm": "ed25519", "key": None}
        errors = validate_passport(p)
        self.assertGreaterEqual(len(errors), 3)
        with self.assertRaises(ValueError):
            create_passport("blogas", "X", "Y", [])


class TestLedger(unittest.TestCase):
    def test_hash_chain_ok(self):
        ledger = ledger_with(["verified", "verified", "failed"])
        self.assertEqual(ledger.verify_chain(), [])
        self.assertEqual(ledger.entries[1]["prev_hash"],
                         ledger.entries[0]["hash"])

    def test_tamper_detected(self):
        ledger = ledger_with(["verified", "failed"])
        tampered = copy.deepcopy(ledger.entries)
        tampered[2]["outcome"] = "verified"   # nesėkmę „pataiso" į sėkmę
        errors = Ledger(tampered).verify_chain()
        self.assertTrue(any("tamper" in e for e in errors))

    def test_jsonl_roundtrip(self):
        ledger = ledger_with(["verified"])
        again = Ledger.from_jsonl(ledger.to_jsonl())
        self.assertEqual(again.verify_chain(), [])
        self.assertEqual(len(again.entries), len(ledger.entries))

    def test_self_verification_rejected(self):
        ledger = Ledger.genesis()
        with self.assertRaises(ValueError):
            ledger.append_outcome("task-1", "agent.muse", "agent.muse",
                                  "translate", "verified")

    def test_duplicate_task_rejected(self):
        ledger = ledger_with(["verified"])
        with self.assertRaises(ValueError):
            ledger.append_outcome("task-0", "agent.muse", "agent.judge",
                                  "translate", "verified")

    def test_vap_verify_integration(self):
        ledger = Ledger.genesis()
        msg = {"protocol": "VAP", "version": "1.0",
               "message_id": "msg-1", "type": "result.verify",
               "from": "agent.hermes", "to": "agent.muse",
               "verified": True,
               "task": {"id": "task-9", "action": "translate"}}
        entry = ledger.append_from_vap_verify(msg, complexity=3)
        self.assertEqual(entry["outcome"], "verified")
        self.assertEqual(entry["worker"], "agent.muse")
        self.assertEqual(entry["evidence"]["vap_message_id"], "msg-1")
        msg2 = dict(msg, message_id="msg-2", verified=False,
                    task={"id": "task-10", "action": "translate"})
        entry2 = ledger.append_from_vap_verify(msg2)
        self.assertEqual(entry2["outcome"], "verification_rejected")


class TestReputation(unittest.TestCase):
    def test_newcomer_neutral_low_confidence(self):
        rep = reputation([], "agent.muse", PASS, now=NOW)
        self.assertEqual(rep["score"], 50.0)
        self.assertEqual(rep["confidence"], 0.0)
        self.assertEqual(rep["level"], "newcomer")

    def test_verified_raises_score(self):
        ledger = ledger_with(["verified"] * 5)
        rep = reputation(ledger.entries, "agent.muse", PASS, now=NOW)
        self.assertGreater(rep["score"], 65)
        self.assertEqual(rep["counts"]["verified"], 5)
        self.assertNotEqual(rep["level"], "newcomer")

    def test_failures_hurt_more_than_success_helps(self):
        good = reputation(ledger_with(["verified"]).entries,
                          "agent.muse", PASS, now=NOW)
        bad = reputation(ledger_with(["failed"]).entries,
                         "agent.muse", PASS, now=NOW)
        self.assertGreater(50 - bad["score"], good["score"] - 50)

    def test_unverified_verifier_weighs_less(self):
        trusted = reputation(
            ledger_with(["verified"] * 5, verifier="agent.judge").entries,
            "agent.muse", PASS, now=NOW)
        unverified = reputation(
            ledger_with(["verified"] * 5, verifier="agent.hermes").entries,
            "agent.muse", PASS, now=NOW)
        self.assertGreater(trusted["score"], unverified["score"])
        self.assertGreater(trusted["confidence"],
                           unverified["confidence"])

    def test_decay(self):
        fresh = reputation(ledger_with(["verified"] * 5).entries,
                           "agent.muse", PASS, now=NOW)
        old = reputation(
            ledger_with(["verified"] * 5,
                        timestamp="2025-12-20T12:00:00Z").entries,
            "agent.muse", PASS, now=NOW)
        self.assertGreater(fresh["score"], old["score"])

    def test_late_completion_worth_less(self):
        ledger = Ledger.genesis()
        ledger.append_outcome("task-late", "agent.muse", "agent.judge",
                              "translate", "verified", complexity=2,
                              on_time=False, timestamp=NOW)
        late = reputation(ledger.entries, "agent.muse", PASS, now=NOW)
        ontime = reputation(ledger_with(["verified"]).entries,
                            "agent.muse", PASS, now=NOW)
        self.assertLess(late["score"], ontime["score"])


class TestAntiSybil(unittest.TestCase):
    def ring_ledger(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
        for worker, verifier in (
            ("agent.ring_a", "agent.ring_b"),
            ("agent.ring_b", "agent.ring_c"),
            ("agent.ring_c", "agent.ring_a"),
        ):
            for i in range(3):
                ledger.append_outcome(
                    f"{worker}-{i}", worker, verifier, "review",
                    "verified", timestamp=NOW,
                )
        return ledger

    def test_detects_three_agent_verification_ring(self):
        analysis = analyze_collusion(self.ring_ledger().entries)
        self.assertEqual(len(analysis["flagged_cycles"]), 1)
        cycle = analysis["flagged_cycles"][0]
        self.assertEqual(set(cycle["agents"]),
                         {"agent.ring_a", "agent.ring_b", "agent.ring_c"})
        self.assertEqual(len(cycle["edges"]), 3)

    def test_cycle_events_are_discounted_in_reputation(self):
        ledger = self.ring_ledger()
        rep = reputation(ledger.entries, "agent.ring_a", {}, now=NOW)
        self.assertEqual(rep["collusion_adjusted_events"], 3)
        self.assertEqual(len(rep["collusion_cycles"]), 1)
        self.assertLess(rep["score"], 60)

    def test_diverse_independent_verifiers_do_not_form_a_cycle(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
        for worker in ("agent.alpha", "agent.beta", "agent.gamma"):
            for verifier in ("agent.judge1", "agent.judge2", "agent.judge3"):
                for i in range(2):
                    ledger.append_outcome(
                        f"{worker}-{verifier}-{i}", worker, verifier,
                        "review", "verified", timestamp=NOW,
                    )
        analysis = analyze_collusion(ledger.entries)
        self.assertEqual(analysis["flagged_cycles"], [])
        self.assertEqual(analysis["flagged_pairs"], [])

    def test_one_verifier_cannot_promote_an_agent(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
        passports = {"agent.judge": {"trust_level": "trusted"}}
        for i in range(6):
            ledger.append_outcome(
                f"single-{i}", "agent.candidate", "agent.judge",
                "review", "verified", timestamp=NOW,
            )
        self.assertEqual(
            promoted_trust_level(ledger.entries, "agent.candidate",
                                 passports, now=NOW),
            "unverified",
        )

    def test_two_distinct_verifiers_can_reach_verified_level(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
        passports = {
            "agent.judge1": {"trust_level": "trusted"},
            "agent.judge2": {"trust_level": "trusted"},
        }
        for i in range(6):
            verifier = "agent.judge1" if i < 3 else "agent.judge2"
            ledger.append_outcome(
                f"diverse-{i}", "agent.candidate", verifier,
                "review", "verified", timestamp=NOW,
            )
        self.assertEqual(
            promoted_trust_level(ledger.entries, "agent.candidate",
                                 passports, now=NOW),
            "verified",
        )

    def test_trusted_level_requires_three_distinct_verifiers(self):
        ledger = Ledger.genesis(timestamp="2026-12-20T00:00:00Z")
        passports = {
            f"agent.judge{i}": {"trust_level": "trusted"}
            for i in (1, 2, 3)
        }
        for i in range(10):
            verifier = f"agent.judge{1 if i < 4 else 2 if i < 7 else 3}"
            ledger.append_outcome(
                f"trusted-{i}", "agent.candidate", verifier,
                "review", "verified", timestamp=NOW,
            )
        self.assertEqual(
            promoted_trust_level(ledger.entries, "agent.candidate",
                                 passports, now=NOW),
            "trusted",
        )


if __name__ == "__main__":
    unittest.main()
