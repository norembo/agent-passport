import math
from datetime import datetime, timezone, timedelta
from reddit_hardening import *

N = "n" * 64
CANDS = [
    {"agent_id": "agent.alpha", "score": 80, "verified_tasks": 5},
    {"agent_id": "agent.beta", "score": 70, "verified_tasks": 3},
    {"agent_id": "agent.gamma", "score": 90, "verified_tasks": 9},
]
checks = 0
def ok(cond, msg):
    global checks; checks += 1
    assert cond, msg
def raises(fn, msg):
    global checks; checks += 1
    try:
        fn()
    except (ValueError, TypeError):
        return
    raise AssertionError(msg)

# canonical ids: variants reject (self-verification bypass)
for bad in ["agent.Worker", " agent.worker", "agent.worker ", "agent.worker\n",
            "agent.wörker", "worker", "agent.", "", None, 7, ["agent.x"], "agent.x/y"]:
    ok(canonical_agent_id(bad) is None, f"bad id {bad!r}")
for good in ["agent.a1", "agent.hermes", "agent.myliupalanga", "agent.x-1_y"]:
    ok(canonical_agent_id(good) == good, f"good id {good}")

# eligibility strictness
pool = eligible_verifiers(CANDS, "agent.worker", "agent.client")
ok(len(pool) == 3, "all eligible")
for bad_cand in [
    {"agent_id": "agent.nan", "score": float("nan"), "verified_tasks": 5},
    {"agent_id": "agent.inf", "score": float("inf"), "verified_tasks": 5},
    {"agent_id": "agent.str", "score": "90", "verified_tasks": 5},
    {"agent_id": "agent.bool", "score": True, "verified_tasks": 5},
    {"agent_id": "agent.over", "score": 101, "verified_tasks": 5},
    {"agent_id": "agent.neg", "score": -1, "verified_tasks": 5},
    {"agent_id": "agent.low", "score": 54.99, "verified_tasks": 5},
    {"agent_id": "agent.zero", "score": 90, "verified_tasks": 0},
    {"agent_id": "agent.vstr", "score": 90, "verified_tasks": "5"},
    {"agent_id": "agent.vbool", "score": 90, "verified_tasks": True},
    {"agent_id": "agent.vfloat", "score": 90, "verified_tasks": 5.0},
    {"agent_id": "agent.vneg", "score": 90, "verified_tasks": -1},
    {"agent_id": "agent.rev", "score": 90, "verified_tasks": 5, "revoked": True},
    {"agent_id": "agent.frz", "score": 90, "verified_tasks": 5, "frozen": True},
    {"agent_id": "agent.inact", "score": 90, "verified_tasks": 5, "status": "inactive"},
    {"agent_id": "agent.worker", "score": 90, "verified_tasks": 5},
    {"agent_id": "agent.client", "score": 90, "verified_tasks": 5},
    {"agent_id": "Agent.alpha", "score": 90, "verified_tasks": 5},
    "not-a-dict", None, 42,
]:
    got = eligible_verifiers([bad_cand], "agent.worker", "agent.client")
    ok(got == [], f"ineligible {bad_cand!r}")
ok(eligible_verifiers(CANDS, "Agent.Worker") == [], "non-canonical worker fails closed")
dup = eligible_verifiers(CANDS + CANDS, "agent.worker")
ok(len(dup) == 3, "duplicates deduped")
ops = {"agent.worker": "op1", "agent.alpha": "op1", "agent.beta": "op2"}
ok([c["agent_id"] for c in eligible_verifiers(CANDS, "agent.worker", operators=ops)]
   == ["agent.beta", "agent.gamma"], "same operator excluded")

# nonce / secret / commitment
for bad_nonce in ["", "short", None, 123, "x" * 31]:
    raises(lambda b=bad_nonce: commitment_for_nonce(b), "bad nonce")
    raises(lambda b=bad_nonce: assignment_seed("t", "agent.worker", None, "r", b), "bad nonce seed")
    raises(lambda b=bad_nonce: audit_seed("e", "root", b), "bad nonce audit")
raises(lambda: derive_nonce("short", "ctx"), "short secret")
raises(lambda: derive_nonce("s" * 64, ""), "empty context")
ok(verify_commitment(N, commitment_for_nonce(N)), "commitment verifies")
ok(not verify_commitment(N, commitment_for_nonce("m" * 64)), "wrong commitment")
ok(not verify_commitment("short", "x"), "bad nonce commitment false")
ok(derive_nonce("s" * 64, "ctx") == derive_nonce("s" * 64, "ctx"), "derive stable")
ok(derive_nonce("s" * 64, "a") != derive_nonce("s" * 64, "b"), "derive context-bound")

# seed delimiter ambiguity + binding
s1 = assignment_seed("a:b", "agent.worker", None, "c", N)
s2 = assignment_seed("a", "agent.worker", None, "b:c", N)
ok(s1 != s2, "delimiter ambiguity removed")
ok(assignment_seed("t", "agent.worker", None, "r", N)
   != assignment_seed("t", "agent.worker", None, "r2", N), "result bound")
ok(assignment_seed("t", "agent.worker", "agent.client", "r", N)
   != assignment_seed("t", "agent.worker", None, "r", N), "submitter bound")
for args in [("", "agent.worker", None, "r"), ("t", "worker", None, "r"),
             ("t", "agent.worker", "Client", "r"), ("t", "agent.worker", None, "")]:
    raises(lambda a=args: assignment_seed(*a, N), f"bad seed args {args}")

# assignment determinism / fail closed
a1, seed1, r1 = assign_verifier("task-1", "agent.worker", CANDS, "res", nonce=N)
a2, seed2, r2 = assign_verifier("task-1", "agent.worker", list(reversed(CANDS)), "res", nonce=N)
ok(a1["agent_id"] == a2["agent_id"] and seed1 == seed2 and r1 == r2, "deterministic")
ok(a1["agent_id"] in r1 and len(r1) == 3, "ranked pool")
none_a, _, none_r = assign_verifier("task-1", "agent.worker",
    [{"agent_id": "agent.worker", "score": 99, "verified_tasks": 9}], "res", nonce=N)
ok(none_a is None and none_r == [], "fail closed, never self")
picks = {assign_verifier(f"task-{i}", "agent.worker", CANDS, "res", nonce=N)[0]["agent_id"]
         for i in range(30)}
ok(len(picks) >= 2, "assignment varies by task")

# sampling
entries = [{"entry_id": f"e{i}", "type": "task_outcome", "outcome": "verified"}
           for i in range(50)]
seed = audit_seed("epoch-1", "root", N)
ok(sample_verified_entries(entries, 0.0, seed) == [], "rate 0")
ok(len(sample_verified_entries(entries, 1.0, seed)) == 50, "rate 1")
ok(sample_verified_entries(entries, 0.5, seed)
   == sample_verified_entries(list(reversed(entries)), 0.5, seed), "order independent")
dup_e = entries + entries
ok(len(sample_verified_entries(dup_e, 1.0, seed)) == 50, "duplicate entry_id once")
mixed = entries + [{"entry_id": "x1", "type": "task_outcome", "outcome": "failed"},
                   {"entry_id": "x2", "type": "other", "outcome": "verified"},
                   {"type": "task_outcome", "outcome": "verified"}, "junk", None]
ok(len(sample_verified_entries(mixed, 1.0, seed)) == 50, "only verified outcomes")
excl = sample_verified_entries(entries, 1.0, seed, exclude_entry_ids={"e0", "e1"})
ok(len(excl) == 48, "already rechecked excluded")
for bad_rate in [float("nan"), float("inf"), -0.1, 1.1, "0.5", True, None]:
    raises(lambda b=bad_rate: sample_verified_entries(entries, b, seed), "bad rate")
raises(lambda: audit_seed("", "root", N), "empty epoch")
ok(audit_seed("e", "root", N) != audit_seed("e", "root2", N), "root bound")

# one-shot anti-shopping
reg = OneShotRegistry()
ok(reg.bind_assignment("task-1", "agent.worker", None, "res1"), "first bind")
ok(reg.bind_assignment("task-1", "agent.worker", None, "res1"), "same context ok")
ok(not reg.bind_assignment("task-1", "agent.worker", None, "res2"), "result shopping rejected")
ok(not reg.bind_assignment("task-1", "agent.other", None, "res1"), "worker swap rejected")
ok(reg.bind_audit_epoch("epoch-1", "root", 0.1), "epoch bind")
ok(reg.bind_audit_epoch("epoch-1", "root", 0.1), "epoch same ok")
ok(not reg.bind_audit_epoch("epoch-1", "root", 0.5), "rate shopping rejected")
ok(not reg.bind_audit_epoch("epoch-1", "root2", 0.1), "root swap rejected")
raises(lambda: reg.bind("", "fp"), "empty key")

# dispute auditor
ranked = ["agent.worker", "agent.verifier", "agent.challenger", "agent.alpha", "agent.beta"]
ok(select_dispute_auditor(ranked, "agent.worker", "agent.verifier", "agent.challenger")
   == "agent.alpha", "dispute excludes all parties")
ok(select_dispute_auditor(ranked[:3], "agent.worker", "agent.verifier", "agent.challenger")
   is None, "no auditor fails closed")
ops2 = {"agent.worker": "op1", "agent.alpha": "op1"}
ok(select_dispute_auditor(ranked, "agent.worker", "agent.verifier", "agent.challenger", ops2)
   == "agent.beta", "operator conflict skipped")
ok(select_dispute_auditor(["Agent.alpha", None, 5], "agent.worker", "agent.verifier",
                          "agent.challenger") is None, "non-canonical ranked rejected")

# revocation validation
now = datetime.now(timezone.utc)
good = {"type": "passport.revoke", "agent_id": "agent.bad", "authority": "agent.bad",
        "reason": "compromised", "prev_hash": None, "hash": "a" * 64,
        "signature": {"algorithm": "ed25519", "value": "c2ln"},
        "timestamp": now.isoformat().replace("+00:00", "Z")}
ok(validate_revocation_entry(good, None, now=now) == [], "good revocation")
for mutate in [
    {"agent_id": "Agent.Bad"}, {"agent_id": "agent.bad "}, {"authority": "ADMIN"},
    {"reason": ""}, {"reason": "  "}, {"prev_hash": "deadbeef"}, {"hash": "xyz"},
    {"hash": "A" * 64}, {"signature": "ed25519"}, {"signature": {"algorithm": "rsa", "value": "x"}},
    {"signature": {"algorithm": "ed25519", "value": ""}}, {"type": "passport.freeze"},
    {"timestamp": (now - timedelta(hours=2)).isoformat()},
    {"timestamp": "not-a-date"}, {"timestamp": now.replace(tzinfo=None).isoformat()},
]:
    e = {**good, **mutate}
    ok(validate_revocation_entry(e, None, now=now) != [], f"bad revocation {mutate}")
for junk in [None, "x", 42, [], {"signature": None}]:
    ok(validate_revocation_entry(junk, None, now=now) != [], "junk revocation no crash")

print(f"{checks}/{checks} checks passed")
assert checks >= 100
