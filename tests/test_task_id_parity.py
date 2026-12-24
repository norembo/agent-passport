"""Shared task_id vectors: Python validator + TaskBoard + ledger parity.

Consumes fixtures/task_id_vectors.json — the same file the Go validator
test reads — so Go/Python task.id validation cannot drift silently.
unittest style on purpose: CI runs `python -m unittest discover -s tests`,
which would silently collect zero tests from plain pytest functions.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk", "python"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "passport"))

from vap import TaskBoard, valid_task_id, validate  # noqa: E402
from passport import Ledger, issue_delegation, slash_verifier  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "..",
                       "fixtures", "task_id_vectors.json"),
          encoding="utf-8") as fh:
    VECTORS = json.load(fh)


def _offer(task_id):
    return {"protocol": "VAP", "version": "1.0", "message_id": "m1",
            "type": "task.offer", "from": "agent.alpha", "to": "agent.beta",
            "task": {"id": task_id, "action": "check"}}


class TestTaskIdParity(unittest.TestCase):
    def test_vectors_count(self):
        self.assertGreaterEqual(len(VECTORS["cases"]), 100)

    def test_valid_task_id_matches_vectors(self):
        for case in VECTORS["cases"]:
            with self.subTest(case=case):
                self.assertIs(valid_task_id(case["id"]), case["valid"])

    def test_validate_offer_matches_vectors(self):
        for case in VECTORS["cases"]:
            with self.subTest(case=case):
                errors = validate(_offer(case["id"]))
                self.assertIs(not errors, case["valid"], errors)

    def test_task_board_matches_vectors(self):
        for case in VECTORS["cases"]:
            with self.subTest(case=case):
                board = TaskBoard()
                try:
                    board.apply(_offer(case["id"]))
                    accepted = True
                except ValueError:
                    accepted = False
                self.assertIs(accepted, case["valid"])

    def test_ledger_append_outcome_matches_vectors(self):
        for case in VECTORS["cases"]:
            with self.subTest(case=case):
                ledger = Ledger()
                try:
                    ledger.append_outcome(case["id"], "agent.alpha",
                                          "agent.beta", "check", "verified")
                    accepted = True
                except ValueError:
                    accepted = False
                self.assertIs(accepted, case["valid"])

    def test_validate_rejects_bad_task_id_on_any_type(self):
        msg = _offer(123)
        msg["type"] = "task.accept"
        self.assertTrue(validate(msg))
        msg["task"] = {"id": "task-1", "action": "check"}
        self.assertEqual(validate(msg), [])

    def test_task_board_without_task_id_is_noop(self):
        board = TaskBoard()
        self.assertIsNone(board.apply({"type": "message.send"}))
        self.assertIsNone(board.apply({"type": "message.send", "task": {}}))
        self.assertIsNone(board.apply({"type": "message.send",
                                       "task": "not-a-dict"}))

    def test_append_from_vap_verify_rejects_bad_task_id(self):
        ledger = Ledger()
        msg = {"protocol": "VAP", "type": "result.verify",
               "from": "agent.beta", "to": "agent.alpha",
               "verified": True, "message_id": "m1",
               "task": {"id": 123, "action": "check"}}
        with self.assertRaises(ValueError):
            ledger.append_from_vap_verify(msg)

    def _verified_entry(self, ledger, task_id):
        return ledger.append_outcome(task_id, "agent.alpha", "agent.beta",
                                     "check", "verified")

    def test_slash_verifier_derived_id_at_128_boundary(self):
        # 122 chars + ":audit" (6) == 128: still canonical, must slash.
        ledger = Ledger()
        task_id = "a" * 122
        entry = self._verified_entry(ledger, task_id)
        slashed = slash_verifier(ledger, entry, "agent.auditor", "bad call")
        self.assertEqual(slashed["task_id"], task_id + ":audit")
        self.assertEqual(len(slashed["task_id"]), 128)
        self.assertTrue(valid_task_id(slashed["task_id"]))

    def test_slash_verifier_rejects_derived_id_over_128(self):
        # A valid 123-128 char id would mint a >128 derived id via
        # _append, bypassing the canonical rule. Reject, append nothing.
        for length in (123, 124, 125, 126, 127, 128):
            with self.subTest(length=length):
                ledger = Ledger()
                entry = self._verified_entry(ledger, "a" * length)
                before = len(ledger.entries)
                with self.assertRaises(ValueError):
                    slash_verifier(ledger, entry, "agent.auditor", "bad call")
                self.assertEqual(len(ledger.entries), before)

    def test_slash_verifier_rejects_noncanonical_original_id(self):
        ledger = Ledger()
        entry = {"outcome": "verified", "task_id": "bad id",
                 "worker": "agent.alpha", "verifier": "agent.beta",
                 "complexity": 1, "entry_id": "entry-x"}
        with self.assertRaises(ValueError):
            slash_verifier(ledger, entry, "agent.auditor", "bad call")
        self.assertEqual(ledger.entries, [])

    def test_issue_delegation_rejects_bad_task_id(self):
        # Validation runs before signing, so a dummy key is enough:
        # every non-canonical id must fail with the task_id error,
        # never reach key loading. 1/True/1.0 must not be conflated.
        bad_ids = [None, 123, 1, True, 1.0, "", [], {}, "a" * 129,
                   "-bad", "bad-", "bad id", "užduotis-1", "task/1"]
        for task_id in bad_ids:
            with self.subTest(task_id=task_id):
                with self.assertRaisesRegex(ValueError, "task_id"):
                    issue_delegation("agent.alpha", "agent.beta",
                                     "summarize", task_id,
                                     "2099-01-01T14:00:00Z", b"not-a-key")

    def test_issue_delegation_accepts_canonical_task_id_shape(self):
        # A canonical id passes validation and only then fails on the
        # dummy key — proving the check does not reject valid ids
        # (full signing round-trip is covered in test_advanced.py).
        for task_id in ("task-1", "a", "a" * 128, "task_1.2:3-4"):
            with self.subTest(task_id=task_id):
                with self.assertRaises(Exception) as ctx:
                    issue_delegation("agent.alpha", "agent.beta",
                                     "summarize", task_id,
                                     "2099-01-01T14:00:00Z", b"not-a-key")
                self.assertNotIn("task_id formatas", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
