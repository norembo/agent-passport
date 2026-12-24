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
from passport import Ledger  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
