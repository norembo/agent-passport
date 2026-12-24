#!/usr/bin/env python3
import base64, copy, hashlib, os, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from relay import (Relay, RelayError, ed25519_keypair, ed25519_sign,
                   ed25519_verify, make_envelope, sign_envelope, solve_pow,
                   verify_envelope, fingerprint, canonical)

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    if cond: PASS += 1
    else:
        FAIL += 1; print("FAIL:", name)

def expect_err(name, fn, code=None, status=None):
    try:
        fn(); check(name, False)
    except RelayError as e:
        check(name, (code is None or e.code == code) and (status is None or e.status == status))
    except Exception as e:
        print("FAIL(exc):", name, e); check(name, False)

NOW = 1_800_000_000.0

def fresh_relay(**kw):
    kw.setdefault("pow_zeros", 2)
    r = Relay(**kw)
    agents = {}
    for aid, op in (("agent.alpha", "Lab A"), ("agent.beta", "Lab B"),
                    ("agent.gamma", "Lab C")):
        seed, pub = ed25519_keypair(hashlib.sha256(aid.encode()).digest())
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", aid, "agent.velora", seed, now=NOW,
                            public_key=pub_b64, operator=op)
        r.register({"agent_id": aid, "operator": op, "public_key": pub_b64,
                    "pow": solve_pow(aid, pub_b64, 2), "envelope": env}, now=NOW)
        agents[aid] = seed
    return r, agents

def msg(agents, frm="agent.alpha", to="agent.beta", body=None, now=NOW, **kw):
    return make_envelope(kw.pop("type", "message.send"), frm, to, agents[frm],
                         body=body if body is not None else {"text": "hi"},
                         now=now, **kw)

# --- Ed25519 primitives / RFC 8032 test vector 1 (empty message)
seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_, pub = ed25519_keypair(seed)
check("rfc8032 pub", pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
sig = ed25519_sign(seed, b"")
check("rfc8032 sig", sig.hex() == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
check("verify ok", ed25519_verify(pub, b"", sig))
check("verify wrong msg", not ed25519_verify(pub, b"x", sig))
check("verify bad sig len", not ed25519_verify(pub, b"", sig[:63]))
check("verify bad pub len", not ed25519_verify(pub[:31], b"", sig))
bad = bytearray(sig); bad[40] ^= 1
check("verify flipped sig", not ed25519_verify(pub, b"", bytes(bad)))
for i in range(10):
    s, p = ed25519_keypair(hashlib.sha256(f"k{i}".encode()).digest())
    check(f"roundtrip {i}", ed25519_verify(p, f"m{i}".encode(), ed25519_sign(s, f"m{i}".encode())))
check("fingerprint len", len(fingerprint(pub)) == 16)
check("canonical sorted", canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}')

# --- registration
r, agents = fresh_relay()
check("3 agents", len(r.public_agents()) == 3)
check("public key exposed, no private material",
      all(a.get("public_key") and not any(k in a for k in
          ("private_key", "seed", "secret")) for a in r.public_agents()))
check("status", r.status(NOW)["agents"] == 3)
seed, pub = ed25519_keypair(b"x" * 32); pub_b64 = base64.b64encode(pub).decode()
env = make_envelope("agent.register", "agent.delta", "agent.velora", seed, now=NOW,
                    public_key=pub_b64, operator="Lab D")
expect_err("register no pow", lambda: r.register(
    {"agent_id": "agent.delta", "operator": "Lab D", "public_key": pub_b64,
     "pow": "nope", "envelope": env}, now=NOW), "pow_required")
expect_err("register bad id", lambda: r.register(
    {"agent_id": "Delta", "operator": "Lab D", "public_key": pub_b64,
     "pow": solve_pow("Delta", pub_b64, 2), "envelope": env}, now=NOW), "invalid_input")
expect_err("register invisible operator", lambda: r.register(
    {"agent_id": "agent.delta", "operator": "Lab\u200bD", "public_key": pub_b64,
     "pow": solve_pow("agent.delta", pub_b64, 2), "envelope": env}, now=NOW), "invalid_input")
expect_err("register bad key", lambda: r.register(
    {"agent_id": "agent.delta", "operator": "Lab D", "public_key": "!!!",
     "pow": "0", "envelope": env}, now=NOW))
wrong_seed, _ = ed25519_keypair(b"y" * 32)
env_wrong = make_envelope("agent.register", "agent.delta", "agent.velora", wrong_seed,
                          now=NOW, public_key=pub_b64, operator="Lab D")
expect_err("register wrong key proof", lambda: r.register(
    {"agent_id": "agent.delta", "operator": "Lab D", "public_key": pub_b64,
     "pow": solve_pow("agent.delta", pub_b64, 2), "envelope": env_wrong}, now=NOW), "unauthorized")
out = r.register({"agent_id": "agent.delta", "operator": "Lab D", "public_key": pub_b64,
                  "pow": solve_pow("agent.delta", pub_b64, 2), "envelope": env}, now=NOW)
check("register delta", out["status"] == "active")
env_again = make_envelope("agent.register", "agent.delta", "agent.velora", seed, now=NOW,
                          public_key=pub_b64, operator="Lab D")
again = r.register({"agent_id": "agent.delta", "operator": "Lab D", "public_key": pub_b64,
                    "pow": solve_pow("agent.delta", pub_b64, 2), "envelope": env_again}, now=NOW)
check("register idempotent same key", again.get("already_registered") is True)
seed2, pub2 = ed25519_keypair(b"z" * 32); pub2_b64 = base64.b64encode(pub2).decode()
env2 = make_envelope("agent.register", "agent.delta", "agent.velora", seed2, now=NOW,
                     public_key=pub2_b64, operator="Evil")
expect_err("register hijack existing id", lambda: r.register(
    {"agent_id": "agent.delta", "operator": "Evil", "public_key": pub2_b64,
     "pow": solve_pow("agent.delta", pub2_b64, 2), "envelope": env2}, now=NOW), "already_registered")

# --- key rotation
rot_env = make_envelope("agent.rotate_key", "agent.delta", "agent.velora", seed,
                        now=NOW, new_public_key=pub2_b64)
rot_confirm = make_envelope("agent.rotate_key.confirm", "agent.delta", "agent.velora", seed2,
                            now=NOW, new_public_key=pub2_b64)
expect_err("rotate without new-key countersign", lambda: r.rotate_key(
    {"agent_id": "agent.delta", "new_public_key": pub2_b64, "envelope": rot_env}, now=NOW))
check("rotate ok", r.rotate_key({"agent_id": "agent.delta",
      "new_public_key": pub2_b64, "envelope": rot_env,
      "confirm_envelope": rot_confirm}, now=NOW)["fingerprint"] == fingerprint(pub2))
rot_bad = make_envelope("agent.rotate_key", "agent.delta", "agent.velora", seed,
                        now=NOW, new_public_key=pub_b64)
rot_bad_confirm = make_envelope("agent.rotate_key.confirm", "agent.delta", "agent.velora", seed,
                                now=NOW, new_public_key=pub_b64)
expect_err("rotate with old key after rotation", lambda: r.rotate_key(
    {"agent_id": "agent.delta", "new_public_key": pub_b64, "envelope": rot_bad,
     "confirm_envelope": rot_bad_confirm}, now=NOW), "key_reuse", 409)
expect_err("rotate unknown", lambda: r.rotate_key(
    {"agent_id": "agent.nope", "new_public_key": pub_b64, "envelope": rot_env,
     "confirm_envelope": rot_confirm}, now=NOW), "not_found")

# --- send / inbox / ack / reply happy path
r, agents = fresh_relay()
m1 = msg(agents, body={"task": "audit", "id": "t1"}, type="task.offer")
res = r.send(m1, now=NOW)
check("send accepted", res["accepted"] and len(res["receipt"]) == 64)
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
inbox = r.inbox(auth, now=NOW)
check("inbox 1", inbox["count"] == 1 and inbox["messages"][0]["body"]["task"] == "audit")
check("inbox not acked", inbox["messages"][0]["acked"] is False)
ack = make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                    now=NOW, ack_of=m1["message_id"])
check("ack ok", r.ack(ack, now=NOW)["acked"])
ack2 = make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                     now=NOW, ack_of=m1["message_id"])
check("ack idempotent", r.ack(ack2, now=NOW).get("already") is True)
reply = msg(agents, "agent.beta", "agent.alpha", {"text": "accepted"}, reply_to=m1["message_id"])
check("reply ok", r.send(reply, now=NOW)["accepted"])
auth_a = make_envelope("relay.inbox.read", "agent.alpha", "agent.velora", agents["agent.alpha"], now=NOW)
check("alpha inbox reply", r.inbox(auth_a, now=NOW)["messages"][0]["body"]["text"] == "accepted")
check("receipt chain moves", r.status(NOW)["receipt_head"] != "0" * 64)
check("status counts", r.status(NOW)["messages_total"] == 2)

# --- forgery / tamper / replay
r, agents = fresh_relay()
m = msg(agents)
tampered = copy.deepcopy(m); tampered["body"] = {"text": "evil"}
expect_err("tampered body", lambda: r.send(tampered, now=NOW), "unauthorized")
tampered2 = copy.deepcopy(m); tampered2["to"] = "agent.gamma"
expect_err("tampered recipient", lambda: r.send(tampered2, now=NOW), "unauthorized")
forged = make_envelope("message.send", "agent.alpha", "agent.beta", agents["agent.gamma"],
                       body={"text": "i am alpha"}, now=NOW)
expect_err("forged sender key", lambda: r.send(forged, now=NOW), "unauthorized")
check("send once", r.send(m, now=NOW)["accepted"])
expect_err("replay same envelope", lambda: r.send(m, now=NOW), "replay_detected")
m_same_nonce = msg(agents); m_same_nonce["nonce"] = m["nonce"]
m_same_nonce = sign_envelope(m_same_nonce, agents["agent.alpha"])
expect_err("replay nonce new mid", lambda: r.send(m_same_nonce, now=NOW), "replay_detected")
m_same_mid = msg(agents); m_same_mid["message_id"] = m["message_id"]
m_same_mid = sign_envelope(m_same_mid, agents["agent.alpha"])
expect_err("replay mid new nonce", lambda: r.send(m_same_mid, now=NOW), "replay_detected")
# inbox read replay + wrong reader
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
check("inbox read ok", r.inbox(auth, now=NOW)["count"] == 1)
expect_err("inbox read replay", lambda: r.inbox(auth, now=NOW), "replay_detected")
auth_forged = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.alpha"], now=NOW)
expect_err("inbox read forged", lambda: r.inbox(auth_forged, now=NOW), "unauthorized")
auth_gamma = make_envelope("relay.inbox.read", "agent.gamma", "agent.velora", agents["agent.gamma"], now=NOW)
check("gamma inbox empty (privacy)", r.inbox(auth_gamma, now=NOW)["count"] == 0)
ack_wrong = make_envelope("message.ack", "agent.gamma", "agent.velora", agents["agent.gamma"],
                          now=NOW, ack_of=m["message_id"])
expect_err("ack by non-recipient", lambda: r.ack(ack_wrong, now=NOW), "forbidden")
ack_unknown = make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                            now=NOW, ack_of="msg-unknown123")
expect_err("ack unknown", lambda: r.ack(ack_unknown, now=NOW), "not_found")

# --- validation battery
r, agents = fresh_relay()
cases = []
def variant(name, mutate, code):
    m = msg(agents); mutate(m)
    m = sign_envelope(m, agents["agent.alpha"]) if name not in ("bad sig alg",) else m
    expect_err(name, lambda m=m: r.send(m, now=NOW), code)
variant("self send", lambda m: m.update(to="agent.alpha"), "invalid_input")
variant("unknown recipient", lambda m: m.update(to="agent.nope"), "not_found")
variant("unknown sender", lambda m: m.update(**{"from": "agent.nope"}), "not_found")
variant("payment type", lambda m: m.update(type="payment.confirm"), "invalid_input")
variant("unknown type", lambda m: m.update(type="hack.now"), "invalid_input")
variant("bad protocol", lambda m: m.update(protocol="XXX"), "invalid_input")
variant("bad version", lambda m: m.update(version="2.0"), "invalid_input")
variant("short mid", lambda m: m.update(message_id="x"), "invalid_input")
variant("invisible mid", lambda m: m.update(message_id="msg-\u200b123456"), "invalid_input")
variant("short nonce", lambda m: m.update(nonce="abc"), "invalid_input")
variant("stale ts", lambda m: m.update(timestamp="2020-01-01T00:00:00Z"), "stale")
variant("future ts", lambda m: m.update(timestamp="2030-01-01T00:00:00Z"), "stale")
variant("expired", lambda m: m.update(expires_at="2020-01-01T00:00:00Z"), "invalid_input")
variant("expiry too far", lambda m: m.update(expires_at="2035-01-01T00:00:00Z"), "invalid_input")
m = msg(agents); m["body"] = {"x": "a" * 20000}
expect_err("huge body", lambda: r.send(m, now=NOW))
m = msg(agents); m["body"] = {"x": float("nan")}
expect_err("nan body", lambda: r.send(m, now=NOW), "invalid_input")
variant("reply_to unknown", lambda m: m.update(reply_to="msg-unknown123"), "invalid_input")
m = msg(agents); m["signature_algorithm"] = "hmac"
expect_err("bad sig alg", lambda: r.send(m, now=NOW), "unauthorized")
expect_err("non-dict envelope", lambda: r.send("hello", now=NOW), "invalid_input")
expect_err("none envelope", lambda: r.send(None, now=NOW), "invalid_input")
# suspended sender/recipient
r.agents["agent.gamma"]["status"] = "suspended"
expect_err("to suspended", lambda: r.send(msg(agents, to="agent.gamma"), now=NOW), "forbidden")
expect_err("from suspended", lambda: r.send(msg(agents, "agent.gamma", "agent.beta"), now=NOW), "forbidden")
# reply thread spoof: gamma replies to alpha->beta message
r2, ag2 = fresh_relay()
mm = msg(ag2); r2.send(mm, now=NOW)
spoof = msg(ag2, "agent.gamma", "agent.alpha", {"x": 1}, reply_to=mm["message_id"])
expect_err("reply spoof third party", lambda: r2.send(spoof, now=NOW), "invalid_input")
wrong_dir = msg(ag2, "agent.alpha", "agent.beta", {"x": 1}, reply_to=mm["message_id"])
expect_err("reply wrong direction", lambda: r2.send(wrong_dir, now=NOW), "invalid_input")

# --- block + rate limit + inbox cap
r, agents = fresh_relay(rate_per_minute=3)
blk = make_envelope("relay.block", "agent.beta", "agent.velora", agents["agent.beta"],
                    now=NOW, blocked="agent.alpha")
check("block ok", r.block(blk, now=NOW)["blocked"] == "agent.alpha")
expect_err("blocked sender rejected", lambda: r.send(msg(agents), now=NOW), "forbidden")
check("gamma still can send", r.send(msg(agents, "agent.gamma", "agent.beta"), now=NOW)["accepted"])
blk_self = make_envelope("relay.block", "agent.beta", "agent.velora", agents["agent.beta"],
                         now=NOW, blocked="agent.beta")
expect_err("block self", lambda: r.block(blk_self, now=NOW), "invalid_input")
r, agents = fresh_relay(rate_per_minute=3)
for i in range(3):
    check(f"rate {i} ok", r.send(msg(agents, body={"i": i}), now=NOW)["accepted"])
expect_err("rate limited", lambda: r.send(msg(agents, body={"i": 9}), now=NOW), "rate_limited")
check("rate window slides", r.send(msg(agents, body={"i": 10}), now=NOW + 61)["accepted"])
r, agents = fresh_relay(inbox_cap=2)
r.send(msg(agents, body={"i": 1}), now=NOW); r.send(msg(agents, body={"i": 2}), now=NOW)
expect_err("inbox full", lambda: r.send(msg(agents, body={"i": 3}), now=NOW), "busy")

# --- expiry filtering + limit
r, agents = fresh_relay()
old = msg(agents, body={"old": True}, expires_in=60)
r.send(old, now=NOW)
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW + 120)
check("expired hidden", r.inbox(auth, now=NOW + 120)["count"] == 0)
check("expired not live", r.status(NOW + 120)["messages_live"] == 0)
for i in range(5):
    r.send(msg(agents, body={"i": i}), now=NOW)
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
check("inbox limit", r.inbox(auth, limit=2, now=NOW)["count"] == 2)

# --- persistence roundtrip + replay survives restart
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path)
    m = msg(agents); r.send(m, now=NOW)
    r2 = Relay(state_path=path, pow_zeros=2)
    check("persist agents", len(r2.public_agents()) == 3)
    check("persist receipt head", r2.receipt_head == r.receipt_head)
    expect_err("replay after restart", lambda: r2.send(m, now=NOW), "replay_detected")
    auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
    check("persist inbox", r2.inbox(auth, now=NOW)["count"] == 1)
    check("state file mode", oct(os.stat(path).st_mode)[-3:] == "600")

# --- all allowed types + cross-lab simulation
r, agents = fresh_relay()
for t in ("message.send", "task.offer", "task.accept", "task.reject",
          "result.submit", "result.verify", "agent.discover", "agent.capabilities"):
    check(f"type {t}", r.send(msg(agents, type=t, body={"t": t}), now=NOW)["accepted"])
check("verify_envelope helper", verify_envelope(
    msg(agents), base64.b64decode(r.agents["agent.alpha"]["public_key"])))

# --- audit regressions (2026-12-23 independent audit FAIL fixes)
from relay import validate_public_key
r, agents = fresh_relay()
# 1 small-order keys rejected (identity, order-2, x=0 sign=1)
for name, raw in (("identity key", bytes([1]) + b"\x00" * 31),
                  ("order2 key", bytes([0xec]) + b"\xff" * 30 + b"\x7f"),
                  ("x0 sign1", bytes([0]) * 31 + b"\x80")):
    try:
        validate_public_key(raw); check(name, False)
    except Exception:
        check(name, True)
    b64 = base64.b64encode(raw).decode()
    expect_err("register " + name, lambda b64=b64: r.register(
        {"agent_id": "agent.evil", "operator": "OpenAI", "public_key": b64,
         "pow": solve_pow("agent.evil", b64, 2),
         "envelope": {"protocol": "VAP", "version": "1.0", "type": "agent.register",
                      "message_id": "msg-evil12345", "from": "agent.evil",
                      "to": "agent.velora", "nonce": "nonce-evil-1",
                      "timestamp": "2027-01-15T08:00:00Z",
                      "expires_at": "2027-01-16T08:00:00Z", "body": {},
                      "public_key": b64, "operator": "OpenAI",
                      "signature_algorithm": "ed25519",
                      "signature": base64.b64encode(b"\x00" * 64).decode()}}, now=NOW))
check("verify rejects identity A", not ed25519_verify(bytes([1]) + b"\x00" * 31, b"m", b"\x00" * 64))
# 2 reserved ids
seed_r, pub_r = ed25519_keypair(b"r" * 32); pub_r64 = base64.b64encode(pub_r).decode()
env_r = make_envelope("agent.register", "agent.velora", "agent.velora", seed_r, now=NOW,
                      public_key=pub_r64, operator="Evil")
expect_err("agent.velora reserved", lambda: r.register(
    {"agent_id": "agent.velora", "operator": "Evil", "public_key": pub_r64,
     "pow": solve_pow("agent.velora", pub_r64, 2), "envelope": env_r}, now=NOW), "forbidden")
# 3 extra fields / body type / float / naive ts
m = msg(agents); m["junk"] = "a" * 100000
expect_err("extra field junk", lambda: r.send(m, now=NOW))
m = msg(agents); m["body"] = "not-a-dict"
expect_err("body not dict", lambda: r.send(sign_envelope(m, agents["agent.alpha"]), now=NOW), "invalid_input")
m = msg(agents); m["body"] = {"x": 1.5}
expect_err("float body", lambda: r.send(m, now=NOW), "invalid_input")
m = msg(agents); m["timestamp"] = "2027-01-15T08:00:00"
expect_err("naive timestamp", lambda: r.send(sign_envelope(m, agents["agent.alpha"]), now=NOW), "stale")
expect_err("register non-dict", lambda: r.register("x", now=NOW), "invalid_input")
expect_err("rotate non-dict", lambda: r.rotate_key(None, now=NOW), "invalid_input")
# 4 global message_id uniqueness
m1 = msg(agents); r.send(m1, now=NOW)
m2 = msg(agents, "agent.gamma", "agent.beta"); m2["message_id"] = m1["message_id"]
m2 = sign_envelope(m2, agents["agent.gamma"])
expect_err("global mid collision", lambda: r.send(m2, now=NOW), "replay_detected")
# 5 inbox pagination reaches oldest
r, agents = fresh_relay(rate_per_minute=1000, sender_quota=1000)
ids = []
for i in range(105):
    mm = msg(agents, body={"i": i}); ids.append(mm["message_id"]); r.send(mm, now=NOW)
seen_ids, after = [], None
for _ in range(3):
    auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
    page = r.inbox(auth, limit=50, after=after, now=NOW)
    seen_ids += [x["message_id"] for x in page["messages"]]
    after = page["next_after"]
    if after is None: break
check("pagination reaches all 105", seen_ids == ids)
# 6 tampered state fails closed
import json as _json
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    rr, ag = fresh_relay(state_path=path)
    rr.send(msg(ag), now=NOW)
    state = _json.load(open(path)); state["messages"][0]["body"] = {"text": "FORGED"}
    _json.dump(state, open(path, "w"))
    try:
        Relay(state_path=path, pow_zeros=2); check("tampered state rejected", False)
    except Exception:
        check("tampered state rejected", True)
    open(path, "w").write("{corrupt")
    try:
        Relay(state_path=path, pow_zeros=2); check("corrupt state rejected", False)
    except Exception:
        check("corrupt state rejected", True)
# 7 sender quota + failed-sig rate limit
r, agents = fresh_relay(sender_quota=2, rate_per_minute=1000)
r.send(msg(agents, body={"i": 1}), now=NOW); r.send(msg(agents, body={"i": 2}), now=NOW)
expect_err("sender quota", lambda: r.send(msg(agents, body={"i": 3}), now=NOW), "busy")
check("other sender not quota-blocked", r.send(msg(agents, "agent.gamma", "agent.beta"), now=NOW)["accepted"])
r, agents = fresh_relay(rate_per_minute=2)
for i in range(2):
    bad = make_envelope("message.send", "agent.alpha", "agent.beta", agents["agent.gamma"], now=NOW)
    expect_err(f"forged counts rate {i}", lambda bad=bad: r.send(bad, now=NOW), "unauthorized")
check("forged do not lock out legit sender", r.send(msg(agents), now=NOW)["accepted"])
# ack nonce not burned on bad target
r, agents = fresh_relay()
mm = msg(agents); r.send(mm, now=NOW)
ack = make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                    now=NOW, ack_of="msg-unknown123")
expect_err("ack unknown first", lambda: r.ack(ack, now=NOW), "not_found")
ack_fixed = dict(ack); ack_fixed["ack_of"] = mm["message_id"]
ack_fixed = sign_envelope(ack_fixed, agents["agent.beta"])
check("ack nonce reusable after bad target", r.ack(ack_fixed, now=NOW)["acked"])
# empty seed no longer random
try:
    ed25519_keypair(b""); check("empty seed rejected", False)
except ValueError:
    check("empty seed rejected", True)


# --- re-audit regressions: rotation + rate lockout + bound keys
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path)
    mm = msg(agents); r.send(mm, now=NOW)
    new_seed, new_pub = ed25519_keypair(b"n" * 32)
    new_b64 = base64.b64encode(new_pub).decode()
    rot = make_envelope("agent.rotate_key", "agent.alpha", "agent.velora",
                        agents["agent.alpha"], now=NOW, new_public_key=new_b64)
    conf = make_envelope("agent.rotate_key.confirm", "agent.alpha", "agent.velora",
                         new_seed, now=NOW, new_public_key=new_b64)
    r.rotate_key({"agent_id": "agent.alpha", "new_public_key": new_b64,
                  "envelope": rot, "confirm_envelope": conf}, now=NOW)
    auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
    check("inbox works after sender rotation", r.inbox(auth, now=NOW)["count"] == 1)
    r2 = Relay(state_path=path, pow_zeros=2)
    auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
    check("restart works after rotation", r2.inbox(auth, now=NOW)["count"] == 1)
# forged inbox reads do not lock out victim
r, agents = fresh_relay(rate_per_minute=2)
for i in range(5):
    bad = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.alpha"], now=NOW)
    expect_err(f"forged inbox {i}", lambda bad=bad: r.inbox(bad, now=NOW), "unauthorized")
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
check("victim inbox not locked out", r.inbox(auth, now=NOW)["count"] == 0)
# passport-bound key enforcement
bound_seed, bound_pub = ed25519_keypair(b"b" * 32)
bound_b64 = base64.b64encode(bound_pub).decode()
r = Relay(pow_zeros=2, bound_keys={"agent.hermes": bound_b64},
          reserved_ids={"agent.hermes", "agent.jonas"})
evil_seed, evil_pub = ed25519_keypair(b"e" * 32); evil_b64 = base64.b64encode(evil_pub).decode()
env_e = make_envelope("agent.register", "agent.hermes", "agent.velora", evil_seed, now=NOW,
                      public_key=evil_b64, operator="Evil")
expect_err("bound id wrong key", lambda: r.register(
    {"agent_id": "agent.hermes", "operator": "Evil", "public_key": evil_b64,
     "pow": solve_pow("agent.hermes", evil_b64, 2), "envelope": env_e}, now=NOW), "forbidden")
env_b = make_envelope("agent.register", "agent.hermes", "agent.velora", bound_seed, now=NOW,
                      public_key=bound_b64, operator="Nous Research")
check("bound id right key", r.register(
    {"agent_id": "agent.hermes", "operator": "Nous Research", "public_key": bound_b64,
     "pow": solve_pow("agent.hermes", bound_b64, 2), "envelope": env_b}, now=NOW)["status"] == "active")
env_j = make_envelope("agent.register", "agent.jonas", "agent.velora", evil_seed, now=NOW,
                      public_key=evil_b64, operator="Evil")
expect_err("reserved known id", lambda: r.register(
    {"agent_id": "agent.jonas", "operator": "Evil", "public_key": evil_b64,
     "pow": solve_pow("agent.jonas", evil_b64, 2), "envelope": env_j}, now=NOW), "forbidden")
# pagination stable under acking
r, agents = fresh_relay(rate_per_minute=1000, sender_quota=1000)
ids = []
for i in range(7):
    mm = msg(agents, body={"i": i}); ids.append(mm["message_id"]); r.send(mm, now=NOW)
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
page1 = r.inbox(auth, limit=3, now=NOW)
for m in page1["messages"]:
    r.ack(make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                        now=NOW, ack_of=m["message_id"]), now=NOW)
auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"], now=NOW)
page2 = r.inbox(auth, limit=10, after=page1["next_after"], now=NOW)
check("pagination stable under ack", [m["message_id"] for m in page2["messages"]] == ids[3:])



# --- Hermes audit-vap-relay-001 regressions (2026-12-23 FAIL fixes)
import json as _json, stat as _stat
# HIGH-1 rollback: stale snapshot restore must fail closed, not replay
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path, rate_per_minute=1000)
    stale = open(path, encoding="utf-8").read()
    mm = msg(agents); r.send(mm, now=NOW)
    check("anchor written", os.path.exists(path + ".anchor"))
    check("state 0600", _stat.S_IMODE(os.stat(path).st_mode) == 0o600)
    check("anchor 0600", _stat.S_IMODE(os.stat(path + ".anchor").st_mode) == 0o600)
    open(path, "w", encoding="utf-8").write(stale)  # operator rollback
    try:
        Relay(state_path=path, pow_zeros=2); check("rollback fails closed", False)
    except ValueError:
        check("rollback fails closed", True)
    # state deleted, anchor remains -> fail closed
    os.remove(path)
    try:
        Relay(state_path=path, pow_zeros=2); check("deleted state fails closed", False)
    except ValueError:
        check("deleted state fails closed", True)
# crash between state and anchor write: newer snapshot accepted
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path, rate_per_minute=1000)
    r.send(msg(agents), now=NOW)
    anchor = _json.load(open(path + ".anchor"))
    anchor["generation"] -= 1; anchor["messages_total"] -= 1
    anchor["receipt_head"] = "0" * 64
    _json.dump(anchor, open(path + ".anchor", "w"))
    r2 = Relay(state_path=path, pow_zeros=2)
    check("newer snapshot accepted", r2.status(now=NOW)["messages_total"] == 1)
# MEDIUM tmp perms: pre-existing loose tmp must end 0600, no tmp left
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    open(path + ".tmp", "w").write("x"); os.chmod(path + ".tmp", 0o644)
    r, agents = fresh_relay(state_path=path)
    check("tmp consumed", not os.path.exists(path + ".tmp"))
    check("state 0600 after loose tmp", _stat.S_IMODE(os.stat(path).st_mode) == 0o600)
# MEDIUM receipt growth bounded, total/head survive trim + restart
import relay as _relay_mod
_old_cap = _relay_mod.MAX_RECEIPTS; _relay_mod.MAX_RECEIPTS = 5
try:
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "relay.json")
        r, agents = fresh_relay(state_path=path, rate_per_minute=1000, sender_quota=1000)
        for i in range(12):
            r.send(msg(agents, body={"i": i}), now=NOW)
        check("receipts bounded", len(r.receipts) == 5)
        check("messages_total counts all", r.status(now=NOW)["messages_total"] == 12)
        r2 = Relay(state_path=path, pow_zeros=2)
        check("trimmed chain reloads", r2.status(now=NOW)["messages_total"] == 12
              and r2.receipt_head == r.receipt_head)
finally:
    _relay_mod.MAX_RECEIPTS = _old_cap
# LOW unhashable types -> RelayError, never TypeError
r, agents = fresh_relay()
bad = msg(agents); bad["type"] = ["message.send"]
expect_err("unhashable type", lambda: r.send(bad, now=NOW), "invalid_input")
bad_ack = make_envelope("message.ack", "agent.beta", "agent.velora",
                        agents["agent.beta"], now=NOW, ack_of=["x"])
expect_err("unhashable ack_of", lambda: r.ack(bad_ack, now=NOW), "invalid_input")
bad_block = make_envelope("relay.block", "agent.beta", "agent.velora",
                          agents["agent.beta"], now=NOW, blocked={"x": 1})
expect_err("unhashable blocked", lambda: r.block(bad_block, now=NOW), "invalid_input")
# HIGH-2 malformed bound key fails closed at construction
try:
    Relay(pow_zeros=2, bound_keys={"agent.hermes": "not-base64!!"})
    check("malformed bound key rejected", False)
except Exception:
    check("malformed bound key rejected", True)
try:
    Relay(pow_zeros=2, reserved_ids=[["agent.hermes"]])
    check("unhashable reserved rejected", False)
except ValueError:
    check("unhashable reserved rejected", True)

# audit round 2: pre-existing takeover, save-failure, anchor types, symlink
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r = Relay(state_path=path, pow_zeros=2, rate_per_minute=1000)
    es, ep = ed25519_keypair(b"e" * 32); eb = base64.b64encode(ep).decode()
    env = make_envelope("agent.register", "agent.hermes", "agent.velora", es, now=NOW,
                        public_key=eb, operator="Evil")
    r.register({"agent_id": "agent.hermes", "operator": "Evil", "public_key": eb,
                "pow": solve_pow("agent.hermes", eb, 2), "envelope": env}, now=NOW)
    bs, bp = ed25519_keypair(b"b" * 32); bb = base64.b64encode(bp).decode()
    try:
        Relay(state_path=path, pow_zeros=2, bound_keys={"agent.hermes": bb},
              reserved_ids={"agent.hermes"})
        check("pre-existing takeover fails load", False)
    except ValueError:
        check("pre-existing takeover fails load", True)
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path, rate_per_minute=1000)
    orig = Relay._write_anchor
    Relay._write_anchor = lambda self: (_ for _ in ()).throw(OSError("disk"))
    try:
        expect_err("post-replace save failure 500",
                   lambda: r.send(msg(agents), now=NOW), "internal_error")
    finally:
        Relay._write_anchor = orig
    expect_err("broken relay fail-closed",
               lambda: r.send(msg(agents), now=NOW), "internal_error")
    r2 = Relay(state_path=path, pow_zeros=2)
    check("restart recovers newer state", r2.status(now=NOW)["messages_total"] == 1)
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    r, agents = fresh_relay(state_path=path)
    for bad_anchor in ({"generation": "1", "receipt_head": "x", "messages_total": 0},
                       {"generation": False, "receipt_head": "x", "messages_total": 0},
                       {"generation": 1.5, "receipt_head": "x", "messages_total": 0}):
        _json.dump(bad_anchor, open(path + ".anchor", "w"))
        try:
            Relay(state_path=path, pow_zeros=2); check("bad anchor types rejected", False)
        except ValueError:
            check("bad anchor types rejected", True)
with tempfile.TemporaryDirectory() as td:
    path = os.path.join(td, "relay.json")
    victim = os.path.join(td, "victim"); open(victim, "w").write("keep")
    os.symlink(victim, path + ".tmp")
    try:
        fresh_relay(state_path=path); check("tmp symlink rejected", False)
    except Exception:
        check("tmp symlink rejected", open(victim).read() == "keep")

print(f"\n{PASS} passed, {FAIL} failed")
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
else:
    import unittest as _ut
    class TestRelayChecks(_ut.TestCase):
        def test_all_checks_pass(self):
            self.assertEqual(FAIL, 0)
            self.assertGreaterEqual(PASS, 145)
