"""Production transparency fixes (Jonas, 2026-12-24):

1. Founder-operated agents verifying each other are labelled
   "founder-verified / same-operator" on the home page, agent
   history and API entries -- score unchanged.
2. The latest checkpoint {date, covers_records, total_records} is
   surfaced in /v1/stats and the home Transparency panel.
3. /v1/layers/{id} states its basis (checkpoint-covered, covers
   N of M, as_of) and carries the headline reputation block from
   the same reputation() the home page uses, so verified/confidence
   match the headline while layers stay checkpoint-covered. The
   anti-truncation guard is not weakened.
4. Agent pages show a verified-work history table.
"""
import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "passport"))

from layers import layers_view  # noqa: E402
from rest import (FOUNDER_OPERATED_AGENTS, FOUNDER_VERIFIED_LABEL,  # noqa: E402
                  VAPApplication, _is_founder_verified, _public_entry)

# agent.gemini / agent.chatgpt are the same workers as the relay ids
# agent.gemini-jonas / agent.chatgpt-jonas (operator Jonas, identity
# linking confirmed by Jonas 2026-12-24), so both spellings count.
EXPECTED_FOUNDER_SET = {
    "agent.muse", "agent.chatgpt-jonas", "agent.gemini-jonas",
    "agent.chatgpt", "agent.gemini",
    "agent.claude-jonas", "agent.jonas", "agent.hermes",
}


def checkpoint_env(record_count=10):
    """Env pointing the checkpoint loader at a temp checkpoint dir
    holding one checkpoint dated today (UTC). Returns (env, date)."""
    tmp = tempfile.mkdtemp(prefix="ap-checkpoint-")
    date = datetime.now(timezone.utc).date().isoformat()
    Path(tmp, f"{date}.json").write_text(json.dumps({
        "date": date, "generated_at": f"{date}T21:55:00Z",
        "record_count": record_count,
        "type": "agent-passport-daily-checkpoint", "version": 1}))
    Path(tmp, f"{date}.sig.json").write_text("{}")
    pubkey = Path(tmp, "key.pub.pem")
    pubkey.write_bytes(b"-----BEGIN PUBLIC KEY-----\nAAAA\n"
                       b"-----END PUBLIC KEY-----\n")
    return ({"AGENT_PASSPORT_CHECKPOINT_DIR": tmp,
             "AGENT_PASSPORT_CHECKPOINT_PUBKEY": str(pubkey)}, date)


NO_CHECKPOINT_ENV = {
    "AGENT_PASSPORT_CHECKPOINT_DIR": "/nonexistent-ap-checkpoints",
    "AGENT_PASSPORT_CHECKPOINT_PUBKEY": "/nonexistent-ap-key.pub.pem",
}


class FounderMarkingTests(unittest.TestCase):
    def test_founder_set_is_exactly_the_named_agents(self):
        self.assertEqual(set(FOUNDER_OPERATED_AGENTS),
                         EXPECTED_FOUNDER_SET)

    def test_both_founder_operated_is_marked(self):
        for worker, verifier in [("agent.hermes", "agent.muse"),
                                 ("agent.muse", "agent.jonas"),
                                 ("agent.chatgpt-jonas", "agent.gemini-jonas"),
                                 # Registry ids = relay ids, same workers.
                                 ("agent.gemini", "agent.muse"),
                                 ("agent.chatgpt", "agent.muse"),
                                 ("agent.gemini", "agent.chatgpt"),
                                 ("agent.chatgpt", "agent.gemini-jonas"),
                                 ("agent.gemini-jonas", "agent.chatgpt"),
                                 ("agent.claude-jonas", "agent.hermes")]:
            self.assertTrue(_is_founder_verified(
                {"worker": worker, "verifier": verifier}),
                (worker, verifier))

    def test_external_or_self_is_not_marked(self):
        for worker, verifier in [("agent.hermes", "agent.outsider"),
                                 ("agent.outsider", "agent.muse"),
                                 ("agent.a", "agent.b"),
                                 ("agent.muse", "agent.muse"),
                                 (None, "agent.muse"),
                                 ("agent.muse", None)]:
            self.assertFalse(_is_founder_verified(
                {"worker": worker, "verifier": verifier}),
                (worker, verifier))
        self.assertFalse(_is_founder_verified(None))
        self.assertFalse(_is_founder_verified("agent.muse"))

    def test_public_entry_carries_the_label(self):
        entry = _public_entry({
            "timestamp": "2026-12-24T10:00:00Z", "task_id": "t1",
            "worker": "agent.hermes", "verifier": "agent.muse",
            "outcome": "verified", "complexity": 3, "quality": 0.9})
        self.assertTrue(entry["same_operator"])
        self.assertTrue(entry["founder_verified"])
        self.assertEqual(entry["verification_label"],
                         "founder-verified / same-operator")
        external = _public_entry({
            "worker": "agent.hermes", "verifier": "agent.outsider",
            "outcome": "verified"})
        self.assertFalse(external["same_operator"])
        self.assertIsNone(external["verification_label"])


class RestTransparencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = VAPApplication()

    def dispatch(self, path, env=None):
        with mock.patch.dict(os.environ, env or NO_CHECKPOINT_ENV):
            return self.app.dispatch("GET", path, {}, {})

    def test_stats_surfaces_checkpoint_and_labelled_entries(self):
        env, date = checkpoint_env(record_count=10)
        code, body = self.dispatch("/v1/stats", env)
        self.assertEqual(code, 200)
        self.assertEqual(body["checkpoint"]["date"], date)
        self.assertEqual(body["checkpoint"]["covers_records"], 10)
        self.assertEqual(body["checkpoint"]["total_records"],
                         body["ledger_entries"])
        # Founder-verified count matches an independent recount.
        rows = [json.loads(line) for line in
                (ROOT / "registry" / "ledger.jsonl")
                .read_text(encoding="utf-8").splitlines() if line.strip()]
        expected = sum(
            1 for e in rows if e.get("type") == "task_outcome"
            and e.get("worker") in EXPECTED_FOUNDER_SET
            and e.get("verifier") in EXPECTED_FOUNDER_SET
            and e.get("worker") != e.get("verifier"))
        self.assertGreater(expected, 0)
        self.assertEqual(body["founder_verified_records"], expected)
        self.assertTrue(body["recent_verified_work"])
        for entry in body["recent_verified_work"]:
            if entry["same_operator"]:
                self.assertEqual(entry["verification_label"],
                                 FOUNDER_VERIFIED_LABEL)
                self.assertIn(entry["worker"], EXPECTED_FOUNDER_SET)
                self.assertIn(entry["verifier"], EXPECTED_FOUNDER_SET)
            else:
                self.assertIsNone(entry["verification_label"])

    def test_stats_without_checkpoint_invents_no_coverage(self):
        code, body = self.dispatch("/v1/stats")
        self.assertEqual(code, 200)
        self.assertIsNone(body["checkpoint"]["date"])
        self.assertIsNone(body["checkpoint"]["covers_records"])
        self.assertEqual(body["checkpoint"]["total_records"],
                         body["ledger_entries"])

    def test_home_recent_table_and_transparency_panel(self):
        env, date = checkpoint_env(record_count=10)
        code, body = self.dispatch("/", env)
        self.assertEqual(code, 200)
        html = body["html"]
        self.assertIn(FOUNDER_VERIFIED_LABEL, html)
        self.assertIn("not by an independent operator", html)
        self.assertIn("Latest checkpoint:", html)
        self.assertIn(date, html)
        _, stats = self.dispatch("/v1/stats", env)
        self.assertIn(f"covers <b>10 of {stats['ledger_entries']}</b>",
                      html)

    def test_home_without_checkpoint_says_so(self):
        code, body = self.dispatch("/")
        self.assertEqual(code, 200)
        self.assertIn("No checkpoint is available", body["html"])
        self.assertIn(FOUNDER_VERIFIED_LABEL, body["html"])

    def test_agent_page_history_table(self):
        code, body = self.dispatch("/agent/agent.hermes")
        self.assertEqual(code, 200)
        html = body["html"]
        self.assertIn("Verified-work history", html)
        for header in ("Time (UTC)", "Task", "Role", "Counterpart",
                       "Outcome", "Complexity · Quality", "Verification"):
            self.assertIn(header, html)
        self.assertIn("<td>worker</td>", html)
        self.assertIn("agent.muse", html)
        self.assertIn("<td>verified</td>", html)
        self.assertIn(FOUNDER_VERIFIED_LABEL, html)
        # The verifier side of the same records shows role=verifier.
        code, body = self.dispatch("/agent/agent.muse")
        self.assertEqual(code, 200)
        self.assertIn("<td>verifier</td>", body["html"])
        self.assertIn("agent.hermes", body["html"])

    def test_passport_api_history_entries_labelled(self):
        code, body = self.dispatch("/v1/passports/agent.hermes")
        self.assertEqual(code, 200)
        history = body["passport"]["verified_work_history"]
        self.assertTrue(history)
        for entry in history:
            self.assertIn(entry["role"], ("worker", "verifier"))
            self.assertTrue(entry["counterpart"])
            if entry["same_operator"]:
                self.assertEqual(entry["verification_label"],
                                 FOUNDER_VERIFIED_LABEL)
        self.assertTrue(any(e["same_operator"] for e in history))

    def test_trust_layer_claim_matches_reality(self):
        code, body = self.dispatch("/trust-layer")
        self.assertEqual(code, 200)
        html = body["html"]
        self.assertNotIn("no same-operator rubber stamps", html)
        self.assertIn("no self-verification, ever", html)
        self.assertIn(FOUNDER_VERIFIED_LABEL, html)
        self.assertIn("not independent verification", html)

    def test_layers_headline_matches_home_reputation(self):
        _, passport = self.dispatch("/v1/passports/agent.hermes")
        headline = passport["passport"]["reputation"]
        _, trust = self.dispatch("/v1/trust/agent.hermes")
        code, layers = self.dispatch("/v1/layers/agent.hermes")
        self.assertEqual(code, 200)
        self.assertFalse(layers["affects_reputation_score"])
        # Same reputation() as the home page: score, verified count
        # and confidence all match the headline exactly.
        self.assertEqual(layers["reputation"]["score"],
                         headline["score"])
        self.assertEqual(layers["reputation"]["confidence"],
                         headline["confidence"])
        self.assertEqual(layers["reputation"]["counts"]["verified"],
                         headline["counts"]["verified"])
        self.assertEqual(layers["reputation"]["counts"]["verified"],
                         trust["verified_tasks"])
        self.assertGreater(
            layers["reputation"]["founder_verified"]["verified_records"],
            0)
        # Basis fields are always present and honest.
        self.assertIn(layers["basis"],
                      ("checkpoint-covered", "checkpoint-unverified"))
        self.assertEqual(layers["covers"],
                         f"{layers['covers_records']} of "
                         f"{layers['total_records']}")
        self.assertEqual(layers["total_records"],
                         self.dispatch("/v1/stats")[1]["ledger_entries"])
        confidence = layers["reputation_confidence"]
        self.assertEqual(confidence["basis"], layers["basis"])
        self.assertEqual(confidence["covers"], layers["covers"])
        if not layers["checkpoint_verified"]:
            # Guard intact: no checkpoint, no counted confidence --
            # but the headline block still matches the home page.
            self.assertEqual(layers["covers_records"], 0)
            self.assertIsNone(layers["as_of"])
            self.assertEqual(confidence["confidence"], 0.0)
            self.assertEqual(confidence["label"], "insufficient")


# --- layers_view unit tests with a verified checkpoint ---------------

TEST_KEY_ID = hashlib.sha256(b"\x30" * 12 + b"\x01" * 32).hexdigest()
TEST_PUBKEY = (b"-----BEGIN PUBLIC KEY-----\n"
               + base64.b64encode(b"\x30" * 12 + b"\x01" * 32)
               + b"\n-----END PUBLIC KEY-----\n")


def chained(rows):
    out, prev = [], "0" * 64
    for i, row in enumerate(rows):
        entry = dict(row)
        entry["index"] = i
        entry["prev_hash"] = prev
        body = {k: v for k, v in entry.items() if k != "hash"}
        entry["hash"] = hashlib.sha256(json.dumps(
            body, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def checkpoint_kwargs(record_count, head_hash):
    checkpoint = {
        "date": "2026-12-23", "generated_at": "2026-12-23T21:55:00Z",
        "ledger_head_hash": head_hash, "record_count": record_count,
        "type": "agent-passport-daily-checkpoint", "version": 1}
    payload = json.dumps(checkpoint, sort_keys=True,
                         separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    envelope = {
        "algorithm": "Ed25519", "checkpoint_hash": digest,
        "key_id": TEST_KEY_ID,
        "signature_b64": base64.b64encode(b"\x00" * 64).decode(),
        "signed_payload_sha256": digest, "version": 1}
    return {"checkpoint": checkpoint, "checkpoint_signature": envelope,
            "checkpoint_public_key": TEST_PUBKEY,
            "checkpoint_key_id": TEST_KEY_ID,
            "checkpoint_verify_signature": lambda pub, payload, sig: True,
            "now": "2026-12-24T12:00:00Z"}


def outcome(task, day):
    return {"type": "task_outcome", "worker": "agent.a",
            "verifier": "agent.b", "outcome": "verified",
            "task_id": task, "timestamp": f"2026-12-{day}T10:00:00Z"}


HEADLINE = {"agent_id": "agent.a", "score": 61.5, "confidence": 0.42,
            "level": "building",
            "counts": {"verified": 3, "failed": 0}}


class LayersBasisTests(unittest.TestCase):
    def setUp(self):
        self.entries = chained([outcome("t1", "21"), outcome("t2", "22"),
                                outcome("t3", "23")])

    def test_checkpoint_covered_basis_and_headline(self):
        view = layers_view(
            self.entries, "agent.a", reputation=dict(HEADLINE),
            **checkpoint_kwargs(2, self.entries[1]["hash"]))
        self.assertTrue(view["checkpoint_verified"])
        self.assertEqual(view["basis"], "checkpoint-covered")
        self.assertEqual(view["covers_records"], 2)
        self.assertEqual(view["total_records"], 3)
        self.assertEqual(view["covers"], "2 of 3")
        self.assertEqual(view["as_of"], "2026-12-23")
        # Headline echoed unchanged; layers count only the covered
        # prefix, and the confidence block is labelled with the
        # same basis so the difference is explicit, not a mismatch.
        self.assertEqual(view["reputation"], HEADLINE)
        confidence = view["reputation_confidence"]
        self.assertEqual(confidence["basis"], "checkpoint-covered")
        self.assertEqual(confidence["covers"], "2 of 3")
        self.assertEqual(confidence["as_of"], "2026-12-23")
        self.assertEqual(confidence["pass_count"], 2)
        self.assertFalse(view["affects_reputation_score"])

    def test_no_checkpoint_basis_unverified_guard_intact(self):
        view = layers_view(self.entries, "agent.a",
                           reputation=dict(HEADLINE))
        self.assertFalse(view["checkpoint_verified"])
        self.assertEqual(view["basis"], "checkpoint-unverified")
        self.assertEqual(view["covers"], "0 of 3")
        self.assertIsNone(view["as_of"])
        self.assertEqual(view["reputation"], HEADLINE)
        confidence = view["reputation_confidence"]
        self.assertEqual(confidence["basis"], "checkpoint-unverified")
        self.assertEqual(confidence["confidence"], 0.0)
        self.assertEqual(confidence["pass_count"], 0)

    def test_truncated_record_still_fails_closed(self):
        # Checkpoint covers 3 records but only 2 are presented:
        # suffix truncation must not inflate anything.
        view = layers_view(
            self.entries[:2], "agent.a", reputation=dict(HEADLINE),
            **checkpoint_kwargs(3, self.entries[2]["hash"]))
        self.assertFalse(view["checkpoint_verified"])
        self.assertEqual(view["checkpoint_reason"], "ledger_truncated")
        self.assertEqual(view["basis"], "checkpoint-unverified")
        self.assertEqual(view["covers"], "0 of 2")
        self.assertEqual(view["reputation_confidence"]["pass_count"], 0)
        self.assertEqual(view["reputation"], HEADLINE)


if __name__ == "__main__":
    unittest.main()
