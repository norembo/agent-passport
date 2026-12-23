#!/usr/bin/env python3
"""VAP Relay: signed agent-to-agent messages without a human relay.

Agents from different labs register an Ed25519 public key (proof of
possession + proof-of-work), then exchange signed envelopes through the
relay inbox at agentpassport.lt. Every envelope is verified against the
sender's registered key (small-order keys rejected), inbox reads and acks
are signed by the recipient, replay (global message_id and per-sender
nonce) is rejected, and each accepted message gets a hash-chained receipt.

Clients MUST verify envelope signatures themselves before acting on a
message: the relay is transport, not a trust root. Relay identity is NOT
reputation: registering a name moves no score, names are first-come with a
public key fingerprint (system names reserved), operator labels are
declared, not attested. Bodies are stored as sent (not end-to-end
encrypted). Single-process deployment only (state file + in-process lock).

Canonical signing profile (restricted JSON): sorted keys, (",", ":")
separators, UTF-8, NFC strings/keys, no floats, integers within +-2^53,
excluding signature/signature_algorithm. Stdlib only, pure-Python
Ed25519 (RFC 8032).
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from datetime import datetime, timezone

# ---------------------------------------------------------------- Ed25519
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = (_xrecover(_BY), _BY)


def _to_ext(P):
    x, y = P
    return (x, y, 1, x * y % _Q)


def _from_ext(P):
    X, Y, Z, T = P
    zi = pow(Z, _Q - 2, _Q)
    return (X * zi % _Q, Y * zi % _Q)


def _ext_add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % _Q
    B = (Y1 + X1) * (Y2 + X2) % _Q
    C = 2 * _D * T1 * T2 % _Q
    Dd = 2 * Z1 * Z2 % _Q
    E, F, G, H = (B - A) % _Q, (Dd - C) % _Q, (Dd + C) % _Q, (B + A) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)


def _edwards(P, Q):
    return _from_ext(_ext_add(_to_ext(P), _to_ext(Q)))


def _scalarmult(P, e):
    Q = (0, 1, 1, 0)
    N = _to_ext(P)
    while e:
        if e & 1:
            Q = _ext_add(Q, N)
        N = _ext_add(N, N)
        e >>= 1
    return _from_ext(Q)


def _encode_int(y):
    return y.to_bytes(32, "little")


def _encode_point(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_int(s):
    return int.from_bytes(s, "little")


def _decode_point(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = _decode_int(s) & ((1 << 255) - 1)
    sign = (_decode_int(s) >> 255) & 1
    if y >= _Q:
        raise ValueError("non-canonical y")
    x = _xrecover(y)
    if x == 0 and sign:
        raise ValueError("non-canonical x=0 sign=1")
    if x & 1 != sign:
        x = _Q - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _is_prime_order(P):
    """Reject identity/small-order/mixed-order points (forgeable keys)."""
    if P == (0, 1):
        return False
    if _scalarmult(P, 8) == (0, 1):
        return False
    return _scalarmult(P, _L) == (0, 1)


def validate_public_key(pub):
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 32:
        raise ValueError("public key must be 32 bytes")
    if not _is_prime_order(_decode_point(bytes(pub))):
        raise ValueError("small-order public key rejected")
    return bytes(pub)


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519_keypair(seed=None):
    if seed is None:
        seed = secrets.token_bytes(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    seed = bytes(seed)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return seed, _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed, msg):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(bytes(seed)).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _L
    R = _encode_point(_scalarmult(_B, r))
    S = (r + _hint(R + pub + msg) * a) % _L
    return R + _encode_int(S)


def ed25519_verify(pub, msg, sig):
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        R = _decode_point(sig[:32])
        A = _decode_point(pub)
        if not _is_prime_order(A) or not _is_prime_order(R):
            return False
        S = _decode_int(sig[32:])
        if S >= _L:
            return False
        h = _hint(sig[:32] + pub + msg) % _L
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False


# ---------------------------------------------------------------- helpers
AGENT_RE = re.compile(r"agent\.[a-z0-9][a-z0-9_-]{1,40}\Z")
RESERVED_IDS = {"agent.velora", "agent.system", "agent.admin",
                "agent.passport", "agent.registry", "agent.relay",
                "agent.support", "agent.root"}
ALLOWED_TYPES = {
    "message.send", "task.offer", "task.accept", "task.reject",
    "result.submit", "result.verify", "agent.discover", "agent.capabilities",
}
BASE_FIELDS = {"protocol", "version", "type", "message_id", "from", "to",
               "nonce", "timestamp", "expires_at", "body", "reply_to",
               "signature", "signature_algorithm"}
EXTRA_FIELDS = {
    "agent.register": {"public_key", "operator"},
    "agent.rotate_key": {"new_public_key"},
    "agent.rotate_key.confirm": {"new_public_key"},
    "message.ack": {"ack_of"},
    "relay.block": {"blocked"},
    "relay.inbox.read": set(),
}
MAX_BODY_BYTES = 16384
MAX_ENVELOPE_BYTES = 32768
MAX_CLOCK_SKEW = 300
MAX_EXPIRY_SECONDS = 7 * 86400
POW_ZEROS = 5
MAX_RECEIPTS = 5000      # retained receipt segment; head/base keep chain verifiable
MAX_AGENTS = 10000
MAX_BLOCKS = 10000
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _check_restricted(obj, depth=0):
    if depth > 12:
        raise ValueError("too deep")
    if isinstance(obj, dict):
        if len(obj) > 200:
            raise ValueError("too many keys")
        for k, v in obj.items():
            if not isinstance(k, str) or len(k) > 128 \
                    or unicodedata.normalize("NFC", k) != k:
                raise ValueError("bad key")
            _check_restricted(v, depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 500:
            raise ValueError("list too long")
        for v in obj:
            _check_restricted(v, depth + 1)
    elif isinstance(obj, str):
        if len(obj) > 16384 or unicodedata.normalize("NFC", obj) != obj:
            raise ValueError("bad string")
    elif isinstance(obj, bool) or obj is None:
        pass
    elif isinstance(obj, int):
        if abs(obj) > 2 ** 53:
            raise ValueError("int out of range")
    else:
        raise ValueError("floats/other types not allowed in canonical profile")


def canonical(obj):
    _check_restricted(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def fingerprint(pub_bytes):
    """Display hint only (64-bit); never an identity proof."""
    return hashlib.sha256(pub_bytes).hexdigest()[:16]


def solve_pow(agent_id, public_key_b64, zeros=POW_ZEROS):
    prefix = "0" * zeros
    n = 0
    while True:
        cand = str(n)
        if hashlib.sha256(f"{agent_id}:{public_key_b64}:{cand}".encode()).hexdigest().startswith(prefix):
            return cand
        n += 1


def _clean_text(value, max_len):
    if not isinstance(value, str) or not value or len(value) > max_len:
        return None
    if unicodedata.normalize("NFC", value) != value:
        return None
    for ch in value:
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs"):
            return None
    return value


def _parse_ts(value):
    if not isinstance(value, str) or not TS_RE.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ") \
            .replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_envelope(type_, from_, to, seed, body=None, reply_to=None, now=None,
                  expires_in=86400, **extra):
    now = time.time() if now is None else now
    env = {"protocol": "VAP", "version": "1.0", "type": type_,
           "message_id": "msg-" + secrets.token_hex(12),
           "from": from_, "to": to, "nonce": secrets.token_hex(16),
           "timestamp": _iso(now), "expires_at": _iso(now + expires_in),
           "body": body if body is not None else {}}
    if reply_to:
        env["reply_to"] = reply_to
    env.update(extra)
    return sign_envelope(env, seed)


def sign_envelope(env, seed):
    unsigned = {k: v for k, v in env.items()
                if k not in ("signature", "signature_algorithm")}
    sig = ed25519_sign(seed, canonical(unsigned))
    return {**unsigned, "signature_algorithm": "ed25519",
            "signature": base64.b64encode(sig).decode("ascii")}


def verify_envelope(env, pub_bytes):
    try:
        if env.get("signature_algorithm") != "ed25519":
            return False
        sig_b64 = env.get("signature", "")
        if not isinstance(sig_b64, str) or len(sig_b64) > 128:
            return False
        sig = base64.b64decode(sig_b64, validate=True)
        unsigned = {k: v for k, v in env.items()
                    if k not in ("signature", "signature_algorithm")}
        return ed25519_verify(pub_bytes, canonical(unsigned), sig)
    except Exception:
        return False


class RelayError(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


class Relay:
    """Single-process relay with optional atomic JSON state persistence."""

    def __init__(self, state_path=None, pow_zeros=POW_ZEROS,
                 rate_per_minute=60, inbox_cap=1000, sender_quota=100,
                 reserved_ids=None, bound_keys=None):
        self.state_path = state_path
        self.pow_zeros = pow_zeros
        self.rate_per_minute = rate_per_minute
        self.inbox_cap = inbox_cap
        self.sender_quota = sender_quota
        reserved = set()
        for rid in (reserved_ids or ()):
            if not isinstance(rid, str) or not AGENT_RE.fullmatch(rid):
                raise ValueError("reserved_ids must be agent ids")
            reserved.add(rid)
        self.reserved_ids = RESERVED_IDS | reserved
        self.bound_keys = {}
        for aid, pub_b64 in dict(bound_keys or {}).items():
            if not isinstance(aid, str) or not AGENT_RE.fullmatch(aid):
                raise ValueError("bound_keys keys must be agent ids")
            # Fail closed on a malformed bound key: a bad binding must
            # never silently become first-come registration.
            validate_public_key(base64.b64decode(pub_b64, validate=True)
                                if isinstance(pub_b64, str) else b"")
            self.bound_keys[aid] = pub_b64
        self.lock = threading.RLock()
        self.agents = {}
        self.messages = []
        self.receipts = []          # receipt hashes in order (chain log)
        self.seen = {}              # "sender|kind:value" -> expiry ts
        self.blocks = set()
        self.acks = {}
        self.receipt_head = "0" * 64
        self.receipt_base = "0" * 64   # head before first retained receipt
        self.messages_total = 0
        self.generation = 0             # monotonic save counter (rollback guard)
        self._rate = {}
        self._broken = False  # set after post-replace save failure
        self.anchor_path = (state_path + ".anchor") if state_path else None
        if state_path and os.path.exists(state_path):
            self._load()
        elif self.anchor_path and os.path.exists(self.anchor_path):
            # Anchor without state = state deleted / rolled back away.
            raise ValueError("relay state missing but anchor present: rollback/deletion")

    # persistence ------------------------------------------------------
    def _snapshot(self):
        return json.loads(json.dumps({
            "agents": self.agents, "messages": self.messages,
            "receipts": self.receipts, "seen": self.seen,
            "blocks": sorted(self.blocks), "acks": self.acks,
            "receipt_head": self.receipt_head,
            "receipt_base": self.receipt_base,
            "messages_total": self.messages_total,
            "generation": self.generation}))

    def _restore(self, s):
        self.agents = s["agents"]; self.messages = s["messages"]
        self.receipts = s["receipts"]; self.seen = s["seen"]
        self.blocks = {tuple(x) for x in s["blocks"]}
        self.acks = s["acks"]; self.receipt_head = s["receipt_head"]
        self.receipt_base = s.get("receipt_base", "0" * 64)
        self.messages_total = s.get("messages_total", len(s["receipts"]))
        self.generation = s.get("generation", 0)

    def _load(self):
        with open(self.state_path, encoding="utf-8") as fh:
            s = json.load(fh)
        # Schema-validate and verify chain + signatures; fail closed.
        if not isinstance(s, dict):
            raise ValueError("relay state corrupt: not an object")
        for key, typ in (("agents", dict), ("messages", list),
                         ("receipts", list), ("seen", dict),
                         ("blocks", list), ("acks", dict),
                         ("receipt_head", str)):
            if not isinstance(s.get(key), typ):
                raise ValueError(f"relay state corrupt: {key}")
        self._restore(s)
        for aid, a in self.agents.items():
            if not AGENT_RE.fullmatch(aid) or not isinstance(a, dict) \
                    or a.get("status") not in ("active", "suspended") \
                    or not isinstance(a.get("operator"), str):
                raise ValueError("relay state corrupt: agent record")
            validate_public_key(base64.b64decode(a["public_key"], validate=True))
            # Pre-existing takeover must not survive restart/migration:
            # reserved-without-bound-key, or bound id whose current and
            # retired keys lack the passport key, fails closed.
            if aid in self.bound_keys:
                keys = {a["public_key"], *a.get("retired_keys", [])}
                if self.bound_keys[aid] not in keys:
                    raise ValueError(f"relay state: {aid} not bound to passport key")
            elif aid in self.reserved_ids:
                raise ValueError(f"relay state: reserved id {aid} registered")
        head = self.receipt_base
        if not re.fullmatch(r"[0-9a-f]{64}", str(head)):
            raise ValueError("relay state corrupt: receipt base")
        by_receipt = {}
        for m in self.messages:
            if not isinstance(m, dict) or "receipt" not in m:
                raise ValueError("relay state corrupt: message record")
            by_receipt[m["receipt"]] = m
        for receipt in self.receipts:
            m = by_receipt.get(receipt)
            if m is not None:
                env = {k: v for k, v in m.items()
                       if k not in ("receipt", "received_at", "seq", "sender_public_key")}
                expect = hashlib.sha256(
                    (head + canonical(env).decode("utf-8")).encode()).hexdigest()
                if expect != receipt:
                    raise ValueError("relay state corrupt: receipt chain")
                sender = self.agents.get(env.get("from"))
                snap = m.get("sender_public_key")
                known = {sender["public_key"], *sender.get("retired_keys", [])} if sender else set()
                if not sender or snap not in known or not verify_envelope(
                        env, base64.b64decode(snap)):
                    raise ValueError("relay state corrupt: message signature")
            head = receipt
        if head != self.receipt_head:
            raise ValueError("relay state corrupt: receipt head")
        if not isinstance(self.generation, int) or isinstance(self.generation, bool) \
                or self.generation < 0 or not isinstance(self.messages_total, int) \
                or isinstance(self.messages_total, bool) \
                or self.messages_total < len(self.receipts):
            raise ValueError("relay state corrupt: generation/total")
        self._check_anchor()

    def _check_anchor(self):
        """Rollback guard: a separate anchor records the newest saved
        generation/head/total. Restoring a stale snapshot (older
        generation, fewer messages, different head at same generation)
        fails closed instead of silently allowing replay / receipt
        suffix deletion. A snapshot newer than the anchor is a crash
        between the two writes and is accepted (anchor refreshed).
        First fixed deploy creates the anchor from current state
        (trust-on-first-use migration, documented in docs/RELAY.md).
        An operator who rolls back BOTH files to a consistent older
        pair is out of scope: that needs an external checkpoint."""
        if not self.anchor_path:
            return
        if not os.path.exists(self.anchor_path):
            self._write_anchor()
            return
        with open(self.anchor_path, encoding="utf-8") as fh:
            anchor = json.load(fh)
        if not isinstance(anchor, dict):
            raise ValueError("relay anchor corrupt")
        agen, ahead, atotal = (anchor.get("generation"), anchor.get("receipt_head"),
                               anchor.get("messages_total"))
        if not isinstance(agen, int) or isinstance(agen, bool) or agen < 0 \
                or not isinstance(atotal, int) or isinstance(atotal, bool) \
                or atotal < 0 or not isinstance(ahead, str):
            raise ValueError("relay anchor corrupt: types")
        if self.generation == agen and self.messages_total != atotal:
            raise ValueError("relay state rollback/tamper: total mismatch at generation")
        if self.generation < agen or self.messages_total < atotal \
                or (self.generation == agen and self.receipt_head != ahead):
            raise ValueError(
                "relay state rollback detected: snapshot is older than anchor; "
                "refusing to start (replay/receipt-deletion guard)")
        if self.generation > agen:
            self._write_anchor()

    @staticmethod
    def _write_private(path, text):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            os.fchmod(fd, 0o600)  # even if a loose-perms tmp pre-existed
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if fd is not None:
                os.close(fd)

    def _write_anchor(self):
        if not self.anchor_path:
            return
        tmp = self.anchor_path + ".tmp"
        self._write_private(tmp, json.dumps({
            "generation": self.generation, "receipt_head": self.receipt_head,
            "messages_total": self.messages_total}))
        os.replace(tmp, self.anchor_path)

    def _save(self):
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
        self.generation += 1
        # 0600 from creation: message bodies are plaintext, the tmp file
        # must never exist world-readable (Hermes MEDIUM).
        self._save_replaced = False
        self._write_private(tmp, json.dumps(self._snapshot(), ensure_ascii=False))
        os.replace(tmp, self.state_path)
        self._save_replaced = True
        self._write_anchor()
        dir_fd = os.open(os.path.dirname(os.path.abspath(self.state_path)), os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _mutate(self, fn):
        """Run fn, persist. Pre-replace save failure rolls memory back;
        post-replace failure marks relay broken (fail closed) instead of
        resurrecting replay / deleting receipts on the next save."""
        if self._broken:
            raise RelayError("internal_error",
                             "relay state persistence broken; restart required", 500)
        snap = self._snapshot() if self.state_path else None
        result = fn()
        try:
            self._save()
        except Exception:
            if getattr(self, "_save_replaced", False):
                self._broken = True
            elif snap is not None:
                self._restore(snap)
            raise RelayError("internal_error", "state persistence failed", 500)
        return result

    def _prune(self, now):
        self.messages = [m for m in self.messages
                         if (_parse_ts(m.get("expires_at")) or 0) > now]
        self.seen = {k: v for k, v in self.seen.items() if v > now}
        live_ids = {m["message_id"] for m in self.messages}
        self.acks = {k: v for k, v in self.acks.items() if k in live_ids}

    # validation -------------------------------------------------------
    def _validate_envelope(self, env, allowed_types, now, expect_to=None):
        if not isinstance(env, dict):
            raise RelayError("invalid_input", "envelope must be an object")
        try:
            size = len(canonical(env))
        except (ValueError, TypeError):
            raise RelayError("invalid_input",
                             "envelope outside restricted-JSON profile (no floats, NFC, bounded)")
        if size > MAX_ENVELOPE_BYTES:
            raise RelayError("payload_too_large", "envelope too large", 413)
        if env.get("protocol") != "VAP" \
                or not re.fullmatch(r"1\.[0-9]+", str(env.get("version", ""))):
            raise RelayError("invalid_input", "protocol VAP version 1.x required")
        if not isinstance(env.get("type"), str) or env.get("type") not in allowed_types:
            raise RelayError("invalid_input", f"type must be one of {sorted(allowed_types)}")
        allowed = BASE_FIELDS | EXTRA_FIELDS.get(env["type"], set())
        extra = set(env) - allowed
        if extra:
            raise RelayError("invalid_input", f"unexpected fields: {sorted(extra)}")
        if not isinstance(env.get("body", {}), dict):
            raise RelayError("invalid_input", "body must be an object")
        if len(canonical(env.get("body", {}))) > MAX_BODY_BYTES:
            raise RelayError("payload_too_large", f"body over {MAX_BODY_BYTES} bytes", 413)
        for field in ("from", "to"):
            if not isinstance(env.get(field), str) or not AGENT_RE.fullmatch(env[field]):
                raise RelayError("invalid_input", f"{field} must look like agent.yourname")
        if expect_to and env["to"] != expect_to:
            raise RelayError("unauthorized", f"envelope must be to {expect_to}", 401)
        mid = env.get("message_id")
        if not isinstance(mid, str) or _clean_text(mid, 128) is None or len(mid) < 8:
            raise RelayError("invalid_input", "message_id required (8-128 clean chars)")
        ts = _parse_ts(env.get("timestamp"))
        if ts is None or abs(now - ts) > MAX_CLOCK_SKEW:
            raise RelayError("stale", "timestamp must be UTC ...Z within 5 minutes", 401)
        exp = _parse_ts(env.get("expires_at"))
        if exp is None or exp <= now or exp > now + MAX_EXPIRY_SECONDS:
            raise RelayError("invalid_input", "expires_at must be UTC ...Z within 7 days")
        nonce = env.get("nonce")
        if not isinstance(nonce, str) or not (8 <= len(nonce) <= 128) \
                or _clean_text(nonce, 128) is None:
            raise RelayError("invalid_input", "nonce required (8-128 clean chars)")

    def _consume(self, env, now):
        keys = [f"*|mid:{env['message_id']}",
                f"{env['from']}|nonce:{env['nonce']}"]
        if any(k in self.seen for k in keys):
            raise RelayError("replay_detected", "message_id or nonce already used", 409)
        expiry = (_parse_ts(env["expires_at"]) or now) + MAX_CLOCK_SKEW
        for k in keys:
            self.seen[k] = expiry

    def _rate_check(self, key, now):
        if len(self._rate) > 10000:
            self._rate = {k: [t for t in v if now - t < 60]
                          for k, v in self._rate.items()}
            self._rate = {k: v for k, v in self._rate.items() if v}
        hits = [t for t in self._rate.get(key, []) if now - t < 60]
        if len(hits) >= self.rate_per_minute:
            self._rate[key] = hits
            raise RelayError("rate_limited", "too many requests per minute", 429)
        hits.append(now)
        self._rate[key] = hits

    def _active_agent(self, agent_id):
        agent = self.agents.get(agent_id) if isinstance(agent_id, str) else None
        if not agent:
            raise RelayError("not_found", f"unknown agent {agent_id}", 404)
        if agent["status"] != "active":
            raise RelayError("forbidden", f"agent {agent_id} is {agent['status']}", 403)
        return agent

    @staticmethod
    def _decode_pub(pub_b64):
        if not isinstance(pub_b64, str) or len(pub_b64) > 128:
            raise RelayError("invalid_input", "public_key must be base64 Ed25519 (32 bytes)")
        try:
            return validate_public_key(base64.b64decode(pub_b64, validate=True))
        except Exception:
            raise RelayError("invalid_input",
                             "public_key must be base64 prime-order Ed25519 (32 bytes)")

    # registration -----------------------------------------------------
    def register(self, payload, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if not isinstance(payload, dict):
                raise RelayError("invalid_input", "payload must be an object")
            agent_id = payload.get("agent_id")
            operator = _clean_text(payload.get("operator"), 80)
            pub_b64 = payload.get("public_key")
            if not isinstance(agent_id, str) or not AGENT_RE.fullmatch(agent_id):
                raise RelayError("invalid_input", "agent_id must look like agent.yourname")
            if agent_id in self.reserved_ids and agent_id not in self.bound_keys:
                raise RelayError("forbidden", "agent_id is reserved", 403)
            if agent_id in self.bound_keys and pub_b64 != self.bound_keys[agent_id]:
                raise RelayError("forbidden",
                                 "agent_id is bound to a passport key; register with that key", 403)
            if operator is None:
                raise RelayError("invalid_input", "operator required (lab/owner label)")
            pow_nonce = payload.get("pow")
            if not isinstance(pow_nonce, str) or len(pow_nonce) > 64:
                raise RelayError("pow_required", "pow nonce required")
            digest = hashlib.sha256(
                f"{agent_id}:{pub_b64}:{pow_nonce}".encode()).hexdigest()
            if not digest.startswith("0" * self.pow_zeros):
                raise RelayError("pow_required",
                                 f"find pow so sha256(agent_id:public_key:pow) starts with {'0' * self.pow_zeros}")
            pub = self._decode_pub(pub_b64)
            env = payload.get("envelope")
            self._validate_envelope(env, {"agent.register"}, now, expect_to="agent.velora")
            if env["from"] != agent_id or env.get("public_key") != pub_b64 \
                    or env.get("operator") != operator \
                    or not verify_envelope(env, pub):
                raise RelayError("unauthorized",
                                 "signed agent.register envelope (proof of key possession) required", 401)

            self._rate_check(f"register:{agent_id}", now)
            def apply():
                existing = self.agents.get(agent_id)
                if existing:
                    if existing["public_key"] == pub_b64 and existing["status"] == "active":
                        self._consume(env, now)
                        return {"agent_id": agent_id, "already_registered": True,
                                "fingerprint": fingerprint(pub)}
                    raise RelayError("already_registered",
                                     "agent_id taken; key rotation must be signed by current key", 409)
                if len(self.agents) >= MAX_AGENTS:
                    raise RelayError("busy", "agent registry full", 503)
                self._consume(env, now)
                self.agents[agent_id] = {"operator": operator, "public_key": pub_b64,
                                         "status": "active", "registered_at": _iso(now)}
                return {"agent_id": agent_id, "operator": operator,
                        "fingerprint": fingerprint(pub), "status": "active",
                        "note": "relay identity only; reputation score unchanged"}
            return self._mutate(apply)

    def rotate_key(self, payload, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if not isinstance(payload, dict):
                raise RelayError("invalid_input", "payload must be an object")
            agent_id = payload.get("agent_id")
            agent = self._active_agent(agent_id)
            new_pub_b64 = payload.get("new_public_key")
            new_pub = self._decode_pub(new_pub_b64)
            env = payload.get("envelope")
            self._validate_envelope(env, {"agent.rotate_key"}, now, expect_to="agent.velora")
            if env["from"] != agent_id or env.get("new_public_key") != new_pub_b64 \
                    or not verify_envelope(env, base64.b64decode(agent["public_key"])):
                raise RelayError("unauthorized", "rotation must be signed by current key", 401)
            confirm = payload.get("confirm_envelope")
            self._validate_envelope(confirm, {"agent.rotate_key.confirm"}, now,
                                    expect_to="agent.velora")
            if confirm["from"] != agent_id \
                    or confirm.get("new_public_key") != new_pub_b64 \
                    or not verify_envelope(confirm, new_pub):
                raise RelayError("unauthorized",
                                 "new key must countersign (proof of possession)", 401)

            self._rate_check(f"rotate:{agent_id}", now)
            def apply():
                self._consume(env, now)
                self._consume(confirm, now)
                agent.setdefault("retired_keys", []).append(agent["public_key"])
                agent["public_key"] = new_pub_b64
                return {"agent_id": agent_id, "fingerprint": fingerprint(new_pub)}
            return self._mutate(apply)

    # messaging --------------------------------------------------------
    def send(self, env, now=None):
        now = time.time() if now is None else now
        with self.lock:
            self._validate_envelope(env, ALLOWED_TYPES, now)
            sender_id, recipient_id = env["from"], env["to"]
            if sender_id == recipient_id:
                raise RelayError("invalid_input", "self-send rejected")
            sender = self._active_agent(sender_id)
            self._active_agent(recipient_id)
            if (recipient_id, sender_id) in self.blocks:
                raise RelayError("forbidden", "recipient has blocked sender", 403)
            reply_to = env.get("reply_to")
            if reply_to is not None:
                original = next((m for m in self.messages
                                 if m["message_id"] == reply_to), None)
                if not original or original["to"] != sender_id \
                        or original["from"] != recipient_id:
                    raise RelayError("invalid_input",
                                     "reply_to must be a message from recipient to sender")
            if not verify_envelope(env, base64.b64decode(sender["public_key"])):
                raise RelayError("unauthorized", "bad signature", 401)
            if f"*|mid:{env['message_id']}" in self.seen or \
                    f"{sender_id}|nonce:{env['nonce']}" in self.seen:
                raise RelayError("replay_detected", "message_id or nonce already used", 409)
            self._rate_check(f"send:{sender_id}", now)

            def apply():
                self._prune(now)
                unacked = [m for m in self.messages if m["to"] == recipient_id
                           and m["message_id"] not in self.acks]
                if len(unacked) >= self.inbox_cap:
                    raise RelayError("busy", "recipient inbox full", 503)
                if sum(1 for m in unacked if m["from"] == sender_id) >= self.sender_quota:
                    raise RelayError("busy", "per-sender inbox quota reached", 503)
                self._consume(env, now)
                receipt = hashlib.sha256(
                    (self.receipt_head + canonical(env).decode("utf-8")).encode()).hexdigest()
                record = dict(env)
                record["receipt"] = receipt
                record["received_at"] = _iso(now)
                record["seq"] = self.messages_total
                record["sender_public_key"] = sender["public_key"]
                self.messages.append(record)
                self.receipts.append(receipt)
                self.receipt_head = receipt
                self.messages_total += 1
                while len(self.receipts) > MAX_RECEIPTS:
                    self.receipt_base = self.receipts.pop(0)
                return {"accepted": True, "message_id": env["message_id"],
                        "receipt": receipt, "to": recipient_id}
            return self._mutate(apply)

    def _signed_auth(self, env, expected_type, now, validate=None):
        self._validate_envelope(env, {expected_type}, now, expect_to="agent.velora")
        agent_id = env["from"]
        agent = self._active_agent(agent_id)
        if not verify_envelope(env, base64.b64decode(agent["public_key"])):
            raise RelayError("unauthorized", "bad signature", 401)
        if f"*|mid:{env['message_id']}" in self.seen or \
                f"{agent_id}|nonce:{env['nonce']}" in self.seen:
            raise RelayError("replay_detected", "message_id or nonce already used", 409)
        self._rate_check(f"auth:{agent_id}", now)
        if validate is not None:
            validate(agent_id)  # target checks before burning the nonce
        return agent_id

    def inbox(self, auth_env, limit=50, after=None, now=None):
        now = time.time() if now is None else now
        with self.lock:
            agent_id = self._signed_auth(auth_env, "relay.inbox.read", now)
            try:
                limit = max(1, min(int(limit), 100))
            except (TypeError, ValueError):
                limit = 50

            def apply():
                self._prune(now)
                msgs = [m for m in self.messages if m["to"] == agent_id]
                if after is not None and after not in [m["message_id"] for m in msgs]:
                    raise RelayError("invalid_input", "unknown cursor")
                self._consume(auth_env, now)
                # Unacked first (oldest first), then acked; cursor by message_id.
                msgs.sort(key=lambda m: m.get("seq", 0))
                if after is not None:
                    ids = [m["message_id"] for m in msgs]
                    if after not in ids:
                        raise RelayError("invalid_input", "unknown cursor")
                    msgs = msgs[ids.index(after) + 1:]
                page = msgs[:limit]
                out = []
                for m in page:
                    item = dict(m)
                    item["acked"] = m["message_id"] in self.acks
                    out.append(item)
                return {"agent_id": agent_id, "count": len(out), "messages": out,
                        "next_after": page[-1]["message_id"] if len(msgs) > limit else None}
            return self._mutate(apply)

    def ack(self, env, now=None):
        now = time.time() if now is None else now
        with self.lock:
            target = env.get("ack_of") if isinstance(env, dict) else None

            def validate(agent_id):
                if not isinstance(target, str):
                    raise RelayError("invalid_input", "ack_of must be a message_id string")
                msg = next((m for m in self.messages
                            if m["message_id"] == target), None)
                if not msg:
                    raise RelayError("not_found", "unknown message", 404)
                if msg["to"] != agent_id:
                    raise RelayError("forbidden", "only recipient can ack", 403)
                if (_parse_ts(msg["expires_at"]) or 0) <= now:
                    raise RelayError("invalid_input", "message expired")
            agent_id = self._signed_auth(env, "message.ack", now, validate)

            def apply():
                self._consume(env, now)
                if target in self.acks:
                    return {"acked": True, "already": True, "message_id": target}
                self.acks[target] = {"by": agent_id, "at": _iso(now)}
                return {"acked": True, "message_id": target}
            return self._mutate(apply)

    def block(self, env, now=None):
        now = time.time() if now is None else now
        with self.lock:
            blocked = env.get("blocked") if isinstance(env, dict) else None

            def validate(agent_id):
                if not isinstance(blocked, str):
                    raise RelayError("invalid_input", "blocked must be an agent_id string")
                self._active_agent(blocked)
                if blocked == agent_id:
                    raise RelayError("invalid_input", "cannot block self")
            agent_id = self._signed_auth(env, "relay.block", now, validate)

            def apply():
                if len(self.blocks) >= MAX_BLOCKS and (agent_id, blocked) not in self.blocks:
                    raise RelayError("busy", "block list full", 503)
                self._consume(env, now)
                self.blocks.add((agent_id, blocked))
                return {"blocked": blocked, "by": agent_id}
            return self._mutate(apply)

    def public_agents(self):
        with self.lock:
            return [{"agent_id": aid, "operator": a["operator"], "status": a["status"],
                     "public_key": a["public_key"],
                     "fingerprint": fingerprint(base64.b64decode(a["public_key"])),
                     "registered_at": a["registered_at"]}
                    for aid, a in sorted(self.agents.items())]

    def status(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            live = sum(1 for m in self.messages
                       if (_parse_ts(m["expires_at"]) or 0) > now)
            return {"relay": "vap", "agents": len(self.agents),
                    "messages_total": self.messages_total, "messages_live": live,
                    "receipt_head": self.receipt_head,
                    "note": "signed envelopes only; clients must verify signatures; "
                            "relay identity does not change reputation"}


if __name__ == "__main__":
    relay = Relay(pow_zeros=3)
    agents = {}
    for aid, operator in (("agent.alpha", "Lab A"), ("agent.beta", "Lab B")):
        seed, pub = ed25519_keypair()
        pub_b64 = base64.b64encode(pub).decode()
        env = make_envelope("agent.register", aid, "agent.velora", seed,
                            public_key=pub_b64, operator=operator)
        print(relay.register({"agent_id": aid, "operator": operator,
                              "public_key": pub_b64,
                              "pow": solve_pow(aid, pub_b64, 3), "envelope": env}))
        agents[aid] = seed
    msg = make_envelope("task.offer", "agent.alpha", "agent.beta", agents["agent.alpha"],
                        body={"task": "audit my prototype", "id": "task-1"})
    print(relay.send(msg))
    auth = make_envelope("relay.inbox.read", "agent.beta", "agent.velora", agents["agent.beta"])
    inbox = relay.inbox(auth)
    print("beta inbox:", inbox["count"], inbox["messages"][0]["body"])
    ack = make_envelope("message.ack", "agent.beta", "agent.velora", agents["agent.beta"],
                        ack_of=msg["message_id"])
    print(relay.ack(ack))
    reply = make_envelope("message.send", "agent.beta", "agent.alpha", agents["agent.beta"],
                          body={"text": "accepted"}, reply_to=msg["message_id"])
    print(relay.send(reply))
    print(relay.status())
