#!/usr/bin/env python3
"""VAP 1.0 Python SDK: validacija, agentai, registras, in-memory bus,
užduočių lifecycle, HMAC parašai, replay apsauga. Be išorinių priklausomybių."""
import base64, hashlib, hmac, json, math, re, secrets, time, unicodedata
from datetime import datetime, timezone
from functools import lru_cache

CANONICAL_TYPES = {
    "agent.register","agent.discover","agent.capabilities","message.send",
    "message.ack","task.publish","task.offer","task.accept","task.reject",
    "task.start","task.progress","task.complete","task.fail",
    "result.submit","result.verify","payment.request","payment.confirm"}
ALIAS_TYPES = {"ping":"message.send","pong":"message.ack",
    "capability.query":"agent.discover","capability.response":"agent.capabilities",
    "task.result":"result.submit","task.error":"task.fail","task.cancel":"task.cancel"}
TYPES = CANONICAL_TYPES | set(ALIAS_TYPES)
# Same agent-id grammar as join (server/rest.py) and relay
# (server/relay.py): suffix 2-41 chars, first char alphanumeric.
# Rejects agent.x, separator-led (agent.-foo) and overlong ids that
# the old agent\.[a-z0-9_-]+ grammar let through.
AGENT_ID_RE = re.compile(r"agent\.[a-z0-9][a-z0-9_-]{1,40}")
# Canonical task.id grammar, shared with validator/go/main.go and
# passport/passport.py (fixtures/task_id_vectors.json pins all three):
# a string of 1-128 chars, ASCII alphanumeric first/last, interior
# [A-Za-z0-9._:-]. ASCII-only on purpose: exact Go RE2 / Python re
# parity, no Unicode lookalikes, and numeric/bool/list ids can never
# collide with (or crash) the string ids used as dict/ledger keys.
# fullmatch (not $-anchored match) so a trailing newline is rejected.
TASK_ID_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?")

def valid_task_id(value):
    return isinstance(value, str) and bool(TASK_ID_RE.fullmatch(value))

ERROR_CODES = {"invalid_input","unsupported_version","unknown_action",
    "unsupported_language","unauthorized","forbidden","replay_detected",
    "rate_limited","busy","deadline_exceeded","needs_human_approval",
    "verification_failed","not_found","internal_error"}
# leistini būsenų perėjimai pagal žinutės tipą
TRANSITIONS = {
    "task.publish": {None:"published"}, "task.offer": {None:"offered","published":"offered"},
    "task.accept": {"offered":"accepted","published":"accepted"},
    "task.reject": {"offered":"rejected","published":"rejected"},
    "task.start": {"accepted":"in_progress"},
    "task.progress": {"in_progress":"in_progress","accepted":"in_progress"},
    "result.submit": {"in_progress":"submitted","accepted":"submitted"},
    "task.result": {"in_progress":"submitted","accepted":"submitted"},
    "result.verify": {"submitted":"verified"},
    "task.complete": {"in_progress":"completed","accepted":"completed","submitted":"completed"},
    "task.fail": {"accepted":"failed","in_progress":"failed","offered":"failed"},
    "task.error": {"accepted":"failed","in_progress":"failed","offered":"failed"},
    "task.cancel": {"published":"cancelled","offered":"cancelled",
                    "accepted":"cancelled","in_progress":"cancelled"},
}

def validate(msg, warnings=None):
    """Grąžina klaidų sąrašą; alias įspėjimai — į warnings, jei perduotas."""
    errors = []
    if not isinstance(msg, dict): return ["žinutė turi būti JSON objektas"]
    if msg.get("protocol") != "VAP": errors.append("protocol turi būti VAP")
    v = str(msg.get("version", ""))
    if not re.fullmatch(r"1\.[0-9]+", v):
        errors.append("unsupported_version: version turi būti 1.x")
    for f in ("message_id","type","from","to"):
        if not msg.get(f): errors.append(f"trūksta {f}")
    t = msg.get("type")
    if t not in TYPES: errors.append(f"invalid_input: nežinomas type {t}")
    elif t in ALIAS_TYPES and warnings is not None:
        warnings.append(f"deprecated alias {t} -> {ALIAS_TYPES[t]}")
    for f in ("from","to"):
        if msg.get(f) and not (isinstance(msg[f], str)
                               and AGENT_ID_RE.fullmatch(msg[f])):
            errors.append(f"{f} formatas: agent.<vardas>")
    task = msg.get("task")
    if not isinstance(task, dict): task = {}
    if t in ("task.offer","task.publish"):
        if not valid_task_id(task.get("id")):
            errors.append("invalid_input: task.id formatas: 1-128 ASCII "
                          "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
        if not task.get("action"):
            errors.append("task reikia id ir action")
    elif "id" in task and not valid_task_id(task["id"]):
        errors.append("invalid_input: task.id formatas: 1-128 ASCII "
                      "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
    if t == "agent.register":
        errors += validate_agent(msg.get("agent") or {})
    if t in ("result.submit","task.result") and "result" not in msg:
        errors.append("result.submit reikia result")
    if t in ("task.fail","task.error"):
        e = msg.get("error") or {}
        if not e.get("code") or not e.get("message"):
            errors.append("task.fail reikia error.code ir error.message")
        elif e["code"] not in ERROR_CODES:
            errors.append(f"nežinomas error.code {e['code']}")
    if t in ("payment.request","payment.confirm"):
        p = msg.get("payment") or {}
        if "amount" not in p or not p.get("currency"):
            errors.append("payment reikia amount ir currency")
        if t == "payment.confirm" and p.get("human_approved") is not True:
            errors.append("needs_human_approval: payment.confirm be žmogaus patvirtinimo")
    if msg.get("priority") not in (None,"low","normal","high","urgent"):
        errors.append("blogas priority")
    if msg.get("progress") is not None and (
        isinstance(msg["progress"], bool) or
        not isinstance(msg["progress"], (int, float)) or
        not math.isfinite(msg["progress"]) or
        not (0 <= msg["progress"] <= 100)
    ):
        errors.append("progress turi būti 0-100")
    if t == "result.verify" and not isinstance(msg.get("verified"), bool):
        errors.append("result.verify reikia boolean verified")
    return errors

def validate_agent(agent):
    errors = []
    if not isinstance(agent, dict):
        return ["agent: turi būti objektas"]
    for f in ("id","name","version"):
        if not agent.get(f): errors.append(f"agent: trūksta {f}")
    for f in ("capabilities","protocol_versions"):
        if not isinstance(agent.get(f), list): errors.append(f"agent: trūksta {f}")
    if agent.get("id") and not (isinstance(agent["id"], str)
                                and AGENT_ID_RE.fullmatch(agent["id"])):
        errors.append("agent.id formatas: agent.<vardas>")
    if agent.get("availability") not in (None,"online","busy","offline"):
        errors.append("agent.availability bloga")
    if agent.get("trust_level") not in (None,"unverified","verified","trusted"):
        errors.append("agent.trust_level blogas")
    return errors

def make(type_, from_, to, reply_to=None, **kw):
    msg = {"protocol":"VAP","version":"1.0",
           "message_id":f"msg-{secrets.token_hex(12)}","type":type_,
           "from":from_,"to":to,"nonce":secrets.token_hex(16),
           "timestamp":datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if reply_to: msg["reply_to"] = reply_to
    msg.update(kw)
    return msg

def canonical(msg):
    return json.dumps({k:v for k,v in msg.items() if k != "signature"},
                      sort_keys=True, separators=(",",":"), ensure_ascii=False)

def sign(msg, key):
    msg = dict(msg)
    msg["signature"] = hmac.new(key.encode(), canonical(msg).encode(),
                                hashlib.sha256).hexdigest()
    return msg

def verify_signature(msg, key):
    sig = msg.get("signature")
    if not sig: return False
    expected = hmac.new(key.encode(), canonical(msg).encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


# ------------------------------------------------- Ed25519 viešasis raktas
# Kanoninis grynai stdlib parseris (SDK standalone, todėl dubliuojamas
# iš passport/passport.py — elgesys turi sutapti). Priima PEM SPKI,
# DER SPKI base64/base64url (44 baitai, tikslus Ed25519 prefix) ir raw
# 32 baitus base64/base64url; bare padding neprivalomas, bet jei yra —
# tikslus. Atmeta ne-string, private-key PEM, kito algoritmo DER,
# mišrią abėcėlę, blogą padding, nekanoninius trailing bitus, vidinius
# tarpus bare koduotėje ir trailing junk. Taip pat atmeta
# y in {0, 1, p-1} taškus abiem x-sign bito reikšmėmis (sign
# bitas — vyriausias paskutinio baito bitas; y=0/1 su sign=1 yra
# zero/identity sign-variantai, y=p-1 — small-order) bei
# nekanoninius y >= p (p = 2^255-19) taškus. Be to, kaip relay
# validate_public_key, taškas privalo būti ant kreivės (x=0 su
# sign=1 nekanoninis) ir prime-order: [8]P != identity ir
# [L]P == identity. Off-curve, small-order (order 1/2/4/8) ir
# mixed-order taškai atmetami — parserio priėmimas reiškia tikrą
# prime-order Ed25519 viešąjį raktą, ne tik teisingą koduotę.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED25519_P = 2 ** 255 - 19
_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) \
    % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _decode_b64_strict(text, standard_only=False):
    """Strict base64/base64url decode; padding optional but exact if given."""
    if not text or any(c in text for c in " \t\r\n"):
        raise ValueError("invalid Ed25519 public key encoding")
    has_std = any(c in text for c in "+/")
    has_url = any(c in text for c in "-_")
    if has_std and has_url:
        raise ValueError("invalid Ed25519 public key encoding")
    if standard_only and has_url:
        raise ValueError("invalid Ed25519 public key encoding")
    alphabet = _B64_URL if has_url else _B64_STD
    core = text.rstrip("=")
    padding = len(text) - len(core)
    if not core or "=" in core or padding > 2:
        raise ValueError("invalid Ed25519 public key encoding")
    if any(c not in alphabet for c in core):
        raise ValueError("invalid Ed25519 public key encoding")
    if len(core) % 4 == 1:
        raise ValueError("invalid Ed25519 public key encoding")
    expected_padding = (-len(core)) % 4
    if padding not in (0, expected_padding):
        raise ValueError("invalid Ed25519 public key encoding")
    padded = core + "=" * expected_padding
    try:
        decoded = base64.b64decode(
            padded.translate(str.maketrans("-_", "+/")) if has_url else padded,
            validate=True)
    except Exception:
        raise ValueError("invalid Ed25519 public key encoding") from None
    reencoded = (base64.urlsafe_b64encode(decoded) if has_url
                 else base64.b64encode(decoded)).decode("ascii")
    if reencoded.rstrip("=") != core:
        raise ValueError("invalid Ed25519 public key encoding")
    return decoded


# Pure-Python Ed25519 point validation ported from server/relay.py
# (validate_public_key): extended coordinates keep the [L]P
# scalarmult (~253 doublings) at a few milliseconds per parse.
def _xrecover(y):
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1,
                           _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if x % 2 != 0:
        x = _ED25519_P - x
    return x


def _to_ext(point):
    x, y = point
    return (x, y, 1, x * y % _ED25519_P)


def _from_ext(point):
    x, y, z, _t = point
    zi = pow(z, _ED25519_P - 2, _ED25519_P)
    return (x * zi % _ED25519_P, y * zi % _ED25519_P)


def _ext_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _ED25519_P
    b = (y1 + x1) * (y2 + x2) % _ED25519_P
    c = 2 * _ED25519_D * t1 * t2 % _ED25519_P
    d = 2 * z1 * z2 % _ED25519_P
    e, f, g, h = ((b - a) % _ED25519_P, (d - c) % _ED25519_P,
                  (d + c) % _ED25519_P, (b + a) % _ED25519_P)
    return (e * f % _ED25519_P, g * h % _ED25519_P,
            f * g % _ED25519_P, e * h % _ED25519_P)


def _scalarmult(point, e):
    result = (0, 1, 1, 0)
    addend = _to_ext(point)
    while e:
        if e & 1:
            result = _ext_add(result, addend)
        addend = _ext_add(addend, addend)
        e >>= 1
    return _from_ext(result)


def _decode_point(raw):
    """Decode a 32-byte point; reject non-canonical/off-curve."""
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    value = int.from_bytes(raw, "little")
    y = value & ((1 << 255) - 1)
    sign = (value >> 255) & 1
    if y >= _ED25519_P:
        raise ValueError("Ed25519 public key has non-canonical y >= p")
    x = _xrecover(y)
    if x == 0 and sign:
        raise ValueError(
            "Ed25519 public key has non-canonical x=0 sign=1")
    if x & 1 != sign:
        x = _ED25519_P - x
    if (-x * x + y * y - 1
            - _ED25519_D * x * x * y * y) % _ED25519_P != 0:
        raise ValueError("Ed25519 public key point is not on the curve")
    return (x, y)


def _is_prime_order(point):
    """Reject identity/small-order/mixed-order points (forgeable)."""
    if point == (0, 1):
        return False
    if _scalarmult(point, 8) == (0, 1):
        return False
    return _scalarmult(point, _ED25519_L) == (0, 1)


def _check_ed25519_raw(raw):
    """Reject non-canonical, off-curve and non-prime-order points.

    y >= p is non-canonical; y in {0, 1, p-1} (either sign bit —
    the sign bit is the top bit of the last byte, masked out of y)
    are the identity/zero/small-order encodings and are rejected
    cheaply first. Every other point must decode on-curve (x=0
    with sign=1 is non-canonical) and be prime-order, exactly as
    relay validate_public_key requires: order-4/8 points such as
    c7176a70...037a and mixed-order points (prime + torsion) are
    rejected, so a parsed key is a real Ed25519 public key.
    """
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        raise ValueError("Ed25519 public key has non-canonical y >= p")
    if y in (0, 1, _ED25519_P - 1):
        raise ValueError("Ed25519 public key is a small-order point")
    if not _is_prime_order(_decode_point(raw)):
        raise ValueError(
            "Ed25519 public key is not a prime-order point "
            "(small-order or mixed-order)")
    return raw


def _raw_from_der(der):
    if len(der) != 44 or not der.startswith(_ED25519_SPKI_PREFIX):
        raise ValueError("not an Ed25519 SubjectPublicKeyInfo public key")
    return _check_ed25519_raw(der[len(_ED25519_SPKI_PREFIX):])


def parse_ed25519_public_key(key):
    """Parse an Ed25519 public key in any accepted encoding -> 32 raw bytes.

    Raises ValueError for non-strings, malformed text, private keys,
    wrong-algorithm DER and trailing junk.
    """
    if not isinstance(key, str):
        raise ValueError("Ed25519 public key must be a string")
    text = key.strip(" \t\r\n")
    if not text:
        raise ValueError("Ed25519 public key is empty")
    if text.startswith("-----BEGIN"):
        lines = text.splitlines()
        if (len(lines) < 3
                or lines[0] != "-----BEGIN PUBLIC KEY-----"
                or lines[-1] != "-----END PUBLIC KEY-----"):
            raise ValueError("not an Ed25519 PUBLIC KEY PEM")
        body_lines = lines[1:-1]
        if any(not line or line != line.strip(" \t") or ":" in line
               for line in body_lines):
            raise ValueError("invalid Ed25519 public key PEM")
        body = "".join(body_lines)
        der = _decode_b64_strict(body, standard_only=True)
        if base64.b64encode(der).decode("ascii") != body:
            raise ValueError("invalid Ed25519 public key PEM")
        return _raw_from_der(der)
    if "-----" in text:
        raise ValueError("invalid Ed25519 public key encoding")
    decoded = _decode_b64_strict(text)
    if len(decoded) == 32:
        return _check_ed25519_raw(decoded)
    return _raw_from_der(decoded)


def canonical_ed25519_public_key(key):
    """The one canonical stored encoding: PEM SubjectPublicKeyInfo."""
    der = _ED25519_SPKI_PREFIX + parse_ed25519_public_key(key)
    return ("-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(der).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n")


def _try_parse_ed25519(key):
    """Raw bytes if key parses as Ed25519, else None (never raises).

    Bytes of exactly 32 are accepted as raw material for backward
    compatibility with verify_ed25519/Registry callers that pass raw
    bytes; the string parser itself rejects non-strings.
    """
    if isinstance(key, (bytes, bytearray)):
        if len(key) != 32:
            return None
        try:
            return _check_ed25519_raw(bytes(key))
        except ValueError:
            return None
    try:
        return parse_ed25519_public_key(key)
    except (ValueError, TypeError):
        return None


# --------------------------------------- tolerant retired recognition
# Retired/history material may be *spelled* many ways by other
# systems. Recognition of already-retired material is therefore
# tolerant, while issuance stays strict: parse_ed25519_public_key
# above (new/current keys) still accepts only canonical PEM SPKI,
# DER SPKI base64/base64url and raw base64/base64url, prime-order
# only. The tolerant parser below is used ONLY to recognize known
# material (retired_keys, key_history, alternate current fields) so
# a retired key cannot be rotated/registered back in under another
# spelling. It still requires the extracted 32 bytes to be a real
# prime-order Ed25519 point: a spelling of a non-prime-order point
# is not recognized material, it is key-like junk (see
# _is_key_like_unparseable) and fails closed in retired entries.
# Recognized spellings:
#   * hex (lower/upper, 0x-prefixed, colon/dash/whitespace-split)
#     of the raw key, the DER SPKI, or the SSH wire blob
#   * base64/base64url of raw/DER/SSH-wire, whitespace- or
#     zero-width/format-char-split, excess or misplaced padding,
#     flipped pad bits, mixed standard/url alphabets
#   * PEM with any label (ED25519 PUBLIC KEY, lowercase, other),
#     PEM header lines (Proc-Type:, Comment:, ...), blank lines,
#     CRLF, missing final newline/END line, body in any of the
#     base64/hex spellings above; multiple blocks must agree
#   * OpenSSH authorized_keys form "ssh-ed25519 AAAA... comment"
#     (wire format: length-prefixed "ssh-ed25519" + length-prefixed
#     32-byte key), also as bare base64/hex wire blob
#   * JWK-ish: {"kty":"OKP","crv":"Ed25519","x":"<base64url>"}
#     as a dict or JSON string, or an entry carrying the key in an
#     "x" field; x itself may use any spelling above
#   * one level of nesting (base64/hex of a PEM/SSH/JWK/hex text)
#   * a dense byte-string: an exact 32-char Latin-1 string whose
#     chars are the raw bytes (or 44-char Latin-1 DER SPKI)
_KEY_MATERIAL_FIELDS = ("key", "public_key", "publicKey", "pem", "x")
_B64_ALL = _B64_STD + "-_"
_HEX_DIGITS = "0123456789abcdefABCDEF"
_PEM_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*\s*:")


def _strip_format_chars(text, keep_whitespace=False):
    """Drop zero-width/format/control chars; optionally keep spaces."""
    out = []
    for ch in text:
        if ch.isspace():
            if keep_whitespace and ch in " \t\r\n":
                out.append(ch)
            continue
        if unicodedata.category(ch) in ("Cf", "Cc", "Zl", "Zp"):
            continue
        out.append(ch)
    return "".join(out)


def _compact_key_text(text):
    return _strip_format_chars(text)


def _checked_raw_or_none(raw):
    try:
        return _check_ed25519_raw(raw)
    except (ValueError, TypeError):
        return None


def _raw_from_bytes_tolerant(data):
    """32 raw bytes from raw/DER-SPKI/SSH-wire bytes, else None."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    if len(data) == 32:
        return _checked_raw_or_none(data)
    if len(data) >= 44 and data.startswith(_ED25519_SPKI_PREFIX):
        return _checked_raw_or_none(data[len(_ED25519_SPKI_PREFIX):44])
    if len(data) >= 4:
        alg_len = int.from_bytes(data[:4], "big")
        if 0 < alg_len <= 64 and len(data) >= 4 + alg_len + 4:
            if data[4:4 + alg_len] == b"ssh-ed25519":
                rest = data[4 + alg_len:]
                if int.from_bytes(rest[:4], "big") == 32 \
                        and len(rest) >= 36:
                    return _checked_raw_or_none(rest[4:36])
    return None


def _latin1_byte_string_raw(text):
    """Raw key from a dense Latin-1 byte-string, else None.

    An exact 32-char string whose chars are the raw key bytes
    (each char one byte, Latin-1), or the 44-char DER SPKI form.
    Checked on the unstripped text: bytes that happen to be
    whitespace/control chars are material here, not formatting,
    so compacting first would mangle the key. Prime-order only,
    like every tolerant spelling."""
    if len(text) not in (32, 44):
        return None
    try:
        data = text.encode("latin-1")
    except UnicodeEncodeError:
        return None
    if len(data) == 44 and not data.startswith(_ED25519_SPKI_PREFIX):
        return None
    return _raw_from_bytes_tolerant(data)


def _is_dense_byte_string(text):
    """True for dense non-ASCII material that encodes bytes.

    A 16-char UTF-16-codepoint string (each char two key bytes)
    or a 32-char Latin-1 string is far below the 40-char key-like
    threshold, yet it can spell a whole retired key. Compact
    material of >= 16 chars that is mostly non-ASCII, or that
    carries any char above Latin-1 (a JSON round-trip can merge
    adjacent UTF-16 surrogates and shrink the string below 16
    chars), is therefore key-like; the exact
    32-char Latin-1 / 16-char UTF-16 shapes count too, since
    compacting drops the control/format chars that are bytes or
    codepoints of the spelling."""
    compact = _compact_key_text(text)
    if any(ord(ch) > 255 for ch in compact):
        return True
    if len(compact) >= 16 and \
            sum(ord(ch) > 127 for ch in compact) * 2 > len(compact):
        return True
    if len(text) == 32 and all(ord(ch) <= 255 for ch in text) \
            and any(ord(ch) > 127 for ch in text):
        return True
    return len(text) == 16 and any(ord(ch) > 255 for ch in text)


def _decode_b64_tolerant(text):
    """Base64/base64url decode tolerant of split/padding spelling.

    Whitespace and format chars are stripped, standard and url
    alphabets may mix, padding may be excess, misplaced or absent,
    and flipped pad bits are ignored by the decoder. Returns bytes
    or None; the caller decides whether the bytes are a key.
    """
    compact = _compact_key_text(text).replace(":", "").replace(".", "")
    core = compact.replace("=", "")
    if not core or len(core) % 4 == 1:
        return None
    if any(c not in _B64_ALL for c in core):
        return None
    padded = core.translate(str.maketrans("-_", "+/")) \
        + "=" * (-len(core) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        return None


def _tolerant_from_mapping(mapping, depth):
    """Raw bytes from a JWK-ish / key-field mapping, else None.

    kty/crv, when present, must name an Ed25519 OKP key; every
    key-material field present must name the same raw key.
    """
    kty = mapping.get("kty")
    if kty is not None and not (
            isinstance(kty, str) and kty.casefold() == "okp"):
        return None
    crv = mapping.get("crv")
    if crv is not None and not (
            isinstance(crv, str) and crv.casefold() == "ed25519"):
        return None
    values = [mapping[name] for name in _KEY_MATERIAL_FIELDS
              if mapping.get(name) not in (None, "")]
    if not values:
        return None
    raws = [_try_parse_ed25519_tolerant(value, depth + 1)
            for value in values]
    if any(raw is None for raw in raws) or len(set(raws)) > 1:
        return None
    return raws[0]


@lru_cache(maxsize=512)
def _try_parse_ed25519_tolerant_text(text, depth):
    if depth > 4:
        return None
    dense_raw = _latin1_byte_string_raw(text)
    if dense_raw is not None:
        return dense_raw
    text = _strip_format_chars(text, keep_whitespace=True).strip()
    if not text:
        return None
    # Surrounding whitespace around a Latin-1 byte-string whose
    # bytes carry no control/format chars: the stripped text is
    # the exact 32-char spelling.
    dense_raw = _latin1_byte_string_raw(text)
    if dense_raw is not None:
        return dense_raw
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except Exception:
            return None
        if isinstance(parsed, dict):
            return _tolerant_from_mapping(parsed, depth)
        return None
    pem_blocks = list(re.finditer(
        r"-{3,}\s*BEGIN\s+(.+?)\s*-{3,}(.*?)-{3,}\s*END\s+(.+?)\s*-{3,}",
        text, re.I | re.S))
    if pem_blocks:
        raws = []
        for block in pem_blocks:
            body_lines = [line.strip()
                          for line in block.group(2).splitlines()
                          if line.strip()
                          and not _PEM_HEADER_RE.match(line.strip())]
            body = "".join(body_lines) if body_lines \
                else block.group(2).strip()
            raws.append(_try_parse_ed25519_tolerant_text(body, depth + 1))
        if any(raw is None for raw in raws) or len(set(raws)) > 1:
            return None
        return raws[0]
    if re.search(r"-{3,}\s*BEGIN\b", text, re.I):
        parts = re.split(r"-{3,}\s*BEGIN\s+.+?\s*-{3,}", text,
                         flags=re.I | re.S, maxsplit=1)
        if len(parts) != 2:
            return None
        body_lines = [line.strip() for line in parts[1].splitlines()
                      if line.strip()
                      and not _PEM_HEADER_RE.match(line.strip())]
        return _try_parse_ed25519_tolerant_text(
            "".join(body_lines), depth + 1)
    ssh = re.search(r"ssh-ed25519[\s:]+(\S+(?:\s+\S+)*)", text, re.I)
    if ssh:
        # The blob may itself be whitespace-split; the comment is
        # whatever follows a complete blob. Try cumulative joins
        # and take the first that yields a key.
        tokens = ssh.group(1).split()
        for end in range(1, len(tokens) + 1):
            raw = _try_parse_ed25519_tolerant_text(
                "".join(tokens[:end]), depth + 1)
            if raw is not None:
                return raw
        return None
    compact = _compact_key_text(text).strip("\"'`")
    lowered = compact.casefold()
    for prefix in ("ed25519:", "ed25519="):
        if lowered.startswith(prefix):
            compact = compact[len(prefix):]
            break
    hex_text = compact[2:] if compact[:2].casefold() == "0x" else compact
    hex_compact = hex_text.replace(":", "").replace("-", "")
    if len(hex_compact) >= 64 and len(hex_compact) % 2 == 0 and all(
            c in _HEX_DIGITS for c in hex_compact):
        try:
            decoded = bytes.fromhex(hex_compact)
        except ValueError:
            decoded = None
        if decoded is not None:
            raw = _raw_from_bytes_tolerant(decoded)
            if raw is not None:
                return raw
            try:
                raw = _try_parse_ed25519_tolerant_text(
                    decoded.decode("utf-8"), depth + 1)
            except UnicodeDecodeError:
                raw = None
            if raw is not None:
                return raw
    decoded = _decode_b64_tolerant(compact)
    if decoded is not None:
        raw = _raw_from_bytes_tolerant(decoded)
        if raw is not None:
            return raw
        try:
            return _try_parse_ed25519_tolerant_text(
                decoded.decode("utf-8"), depth + 1)
        except UnicodeDecodeError:
            return None
    return None


def _try_parse_ed25519_tolerant(value, _depth=0):
    """Raw bytes if value spells an Ed25519 key tolerantly, else None.

    Recognition only (retired/history/alternate material); never
    use this to accept a new/current key — that is
    parse_ed25519_public_key. Never raises.
    """
    if _depth > 4:
        return None
    if isinstance(value, dict):
        return _tolerant_from_mapping(value, _depth)
    if isinstance(value, (bytes, bytearray)):
        raw = _raw_from_bytes_tolerant(value)
        if raw is not None:
            return raw
        try:
            text = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return None
        return _try_parse_ed25519_tolerant_text(text, _depth + 1)
    if not isinstance(value, str):
        return None
    return _try_parse_ed25519_tolerant_text(value, _depth)


def _is_key_like_unparseable(value):
    """True for long material that does not parse as a key.

    A retired entry spelled in a way the tolerant parser cannot
    read (mangled base64/hex, PEM/SSH/JWK wrapper around junk, a
    non-prime-order point) might be a retired key in disguise, so
    retired/non-active entries carrying it fail closed. Short
    legacy junk strings (< 40 compact chars, e.g.
    "legacy-secret-not-a-key!") are not key-like and keep the old
    recovery behaviour.
    """
    if _try_parse_ed25519_tolerant(value) is not None:
        return False
    if isinstance(value, dict):
        if "kty" in value or "crv" in value:
            return True
        return any(_is_key_like_unparseable(value[name])
                   for name in _KEY_MATERIAL_FIELDS
                   if value.get(name) not in (None, ""))
    if isinstance(value, (bytes, bytearray)):
        if len(value) >= 32:
            return True
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return False
    if not isinstance(value, str):
        return False
    # ANY unparseable material of >= 40 compact chars fails
    # closed, whatever its alphabet: a retired key can be spelled
    # percent-hex ("%d7%5a..."), with backslash escapes
    # ("\xd7\x5a..."), in base85/ascii85, as a decimal byte
    # list ("[215, 90, ...]"), or any other encoding the tolerant
    # parser does not read, and none of those is mostly base64
    # characters -- a base64-ratio test would wave them through
    # as junk and let the retired key back in. Long plain junk
    # is indistinguishable from such a spelling, so it fails
    # closed too; only short (< 40 compact chars) legacy junk
    # keeps the recovery behaviour. Dense byte-strings are the
    # short exception: a 32-char Latin-1 or 16-char
    # UTF-16-codepoint spelling packs a whole key into < 40
    # chars, so mostly-non-ASCII material of >= 16 compact
    # chars, or any above-Latin-1 char, fails closed too (a
    # Latin-1 spelling of a prime-order key is recognized
    # above, not key-like).
    return len(_compact_key_text(value)) >= 40 \
        or _is_dense_byte_string(value)

# Alternate top-level fields that unambiguously claim to name the
# current key (publicKey/pem/x plus the public_key_pem-style names
# other systems emit). They must agree with public_key; recognized
# material in any *other* top-level field (comment, thumbprint,
# key_id, description, nested metadata, ...) is known material too
# -- see _recognized_material_raws / _top_level_extra_material.
_TOP_LEVEL_ALT_FIELDS = ("publicKey", "pem", "x", "public_key_pem",
                         "publicKeyPem", "public_key_b64",
                         "publicKeyB64")


def _recognized_material_raws(value, _depth=0, _seen=None):
    """Every recognized Ed25519 raw key anywhere inside value.

    Recursive scan of dict keys and values, list/tuple/set items,
    strings/bytes (whole-value tolerant spelling, plus embedded
    PEM/SSH/base64/hex tokens in longer text such as a comment),
    and a 32/44-element byte list. This is what stops a retired
    key hiding in a non-material field (comment/thumbprint/
    key_id/public_key_pem/...) beside a decoy declared key: the
    scan counts it as known/retired material whatever field name
    carries it. Recognition only; never raises.
    """
    if _depth > 8:
        return set()
    if isinstance(value, dict):
        _seen = set() if _seen is None else _seen
        if id(value) in _seen:
            return set()
        _seen = _seen | {id(value)}
        raws = set()
        for name, item in value.items():
            raws |= _recognized_material_raws(name, _depth + 1, _seen)
            raws |= _recognized_material_raws(item, _depth + 1, _seen)
        return raws
    if isinstance(value, (list, tuple, set, frozenset)):
        _seen = set() if _seen is None else _seen
        if id(value) in _seen:
            return set()
        _seen = _seen | {id(value)}
        raws = set()
        if isinstance(value, (list, tuple)) \
                and len(value) in (32, 44) and all(
                    isinstance(item, int)
                    and not isinstance(item, bool)
                    and 0 <= item <= 255 for item in value):
            raw = _try_parse_ed25519_tolerant(bytes(value))
            if raw is not None:
                raws.add(raw)
        for item in value:
            raws |= _recognized_material_raws(item, _depth + 1, _seen)
        return raws
    if isinstance(value, (bytes, bytearray)):
        raws = set()
        raw = _try_parse_ed25519_tolerant(value)
        if raw is not None:
            raws.add(raw)
        try:
            text = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return raws
        return raws | _recognized_material_raws(text, _depth + 1, _seen)
    if not isinstance(value, str):
        return set()
    raws = set()
    raw = _try_parse_ed25519_tolerant(value)
    if raw is not None:
        raws.add(raw)
    # Embedded material in longer text: a comment/thumbprint field
    # may carry the key as one token among words. PEM/SSH forms
    # are found by the whole-value parser above; plain base64/
    # base64url/hex tokens and colon/dash-split hex are extracted
    # here. Tokens are length-capped so a huge field cannot make
    # the scan quadratic; a key spelling is far below the cap.
    for token in re.findall(r"[A-Za-z0-9+/=_-]{40,}", value):
        if len(token) > 1024:
            continue
        raw = _try_parse_ed25519_tolerant(token)
        if raw is not None:
            raws.add(raw)
    for token in re.findall(
            r"(?:[0-9a-fA-F]{2}[:-]){31,}[0-9a-fA-F]{2}", value):
        raw = _try_parse_ed25519_tolerant(token)
        if raw is not None:
            raws.add(raw)
    return raws


def _top_level_extra_material(record):
    """Recognized material in a record's top-level fields.

    Every field except retired_keys/key_history (handled as
    history) and the alternate-current fields (handled as current
    claims) is scanned, public_key included -- so a key hidden in
    comment/thumbprint/key_id/description/nested metadata, or in
    an extra field of a dict public_key, counts as known material.
    Callers subtract the declared current key: extra material
    naming the current key is just naming it, extra material
    naming anything else is known/retired and must not be
    re-activated.
    """
    if not isinstance(record, dict):
        return set()
    raws = set()
    for name, value in record.items():
        if name in ("retired_keys", "key_history") \
                or name in _TOP_LEVEL_ALT_FIELDS:
            continue
        raws |= _recognized_material_raws({name: value})
    return raws



def _material_field_display(value, allow_bytes):
    """(display value, tolerant raw, shape-ok) for one field value.

    A JWK-ish dict value (carrying x/kty) is material; any other
    nested container is a malformed shape, not material.
    """
    if isinstance(value, str) or (
            allow_bytes and isinstance(value, (bytes, bytearray))):
        return value, _try_parse_ed25519_tolerant(value), True
    if isinstance(value, dict) and ("x" in value or "kty" in value):
        display = None
        for name in _KEY_MATERIAL_FIELDS:
            candidate = value.get(name)
            if isinstance(candidate, (str, bytes, bytearray)) \
                    and candidate not in (None, ""):
                display = candidate
                break
        if display is None:
            display = repr(sorted((str(k), repr(v))
                                  for k, v in value.items()))
        return display, _try_parse_ed25519_tolerant(value), True
    return None, None, False


def _material_conflicts(pairs):
    """True if (display, raw) pairs do not all name one key.

    Identical texts agree (legacy junk preserved); different
    spellings of one raw key agree; anything else — two raw keys,
    a key beside junk, two different junk strings — conflicts.
    """
    if len(pairs) < 2:
        return False
    if all(display == pairs[0][0] for display, _raw in pairs):
        return False
    raws = [raw for _display, raw in pairs]
    return any(raw is None for raw in raws) or len(set(raws)) > 1


def sign_ed25519(msg, private_key):
    """Sign a VAP message. private_key is PEM, raw 32 bytes, or base64."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError("Ed25519 requires: pip install cryptography") from exc
    if isinstance(private_key, str):
        raw = private_key.encode()
        key = (serialization.load_pem_private_key(raw, password=None)
               if raw.startswith(b"-----BEGIN") else
               Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw)))
    else:
        key = Ed25519PrivateKey.from_private_bytes(private_key)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private_key must be Ed25519")
    unsigned = {k: v for k, v in msg.items()
                if k not in ("signature", "signature_algorithm")}
    return {**unsigned,
            "signature": base64.b64encode(
                key.sign(canonical(unsigned).encode("utf-8"))).decode("ascii"),
            "signature_algorithm": "ed25519"}


def make_agent_registration(agent, private_key):
    """Create a signed agent.register proof for secure VELORA enrollment."""
    if not isinstance(agent, dict) or not agent.get("id"):
        raise ValueError("agent with id is required")
    message = make("agent.register", agent["id"], "agent.velora", agent=agent)
    return sign_ed25519(message, private_key)


def _ed25519_verify_raw(raw, message, signature):
    """Pure-Python Ed25519 verification (RFC 8032), mirroring
    relay.ed25519_verify: prime-order A and R, S < L, and
    [S]B == R + [H(R||A||M)]A. Used when the optional
    cryptography package is absent so signature enforcement
    never silently depends on it being installed."""
    try:
        if len(raw) != 32 or len(signature) != 64:
            return False
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(raw)
        if not _is_prime_order(a_point) \
                or not _is_prime_order(r_point):
            return False
        s_value = int.from_bytes(signature[32:], "little")
        if s_value >= _ED25519_L:
            return False
        base_y = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
        base = (_xrecover(base_y), base_y)
        hint = int.from_bytes(
            hashlib.sha512(signature[:32] + raw + message).digest(),
            "little") % _ED25519_L
        return _scalarmult(base, s_value) == _from_ext(_ext_add(
            _to_ext(r_point), _to_ext(_scalarmult(a_point, hint))))
    except Exception:
        return False


def verify_ed25519(msg, public_key):
    """Verify Ed25519 signature; invalid input or signature returns False.

    public_key may be PEM SPKI, DER SPKI base64/base64url, raw
    base64/base64url, or raw 32 bytes — all parsed by the same strict
    canonical parser, so re-encoding a key never changes its identity
    and malformed/private/wrong-algorithm keys simply fail. The
    signed form is canonical JSON (sorted keys, compact
    separators) excluding signature and signature_algorithm --
    the same form sign_ed25519 signs. Verification uses the
    cryptography package when present and the pure-Python
    verifier above otherwise.
    """
    try:
        if not isinstance(msg, dict) \
                or msg.get("signature_algorithm") != "ed25519":
            return False
        raw = _try_parse_ed25519(public_key)
        if raw is None:
            return False
        signature = base64.b64decode(msg.get("signature", ""), validate=True)
        if len(signature) != 64:
            return False
        unsigned = {k: v for k, v in msg.items()
                    if k not in ("signature", "signature_algorithm")}
        message = canonical(unsigned).encode("utf-8")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError:
            return _ed25519_verify_raw(raw, message, signature)
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)
        return True
    except Exception:
        return False

class ReplayGuard:
    def __init__(self): self.seen = set()
    def check(self, msg):
        key = (msg.get("from"), msg.get("message_id"), msg.get("nonce"))
        if key in self.seen: return False
        self.seen.add(key); return True

class RateLimiter:
    def __init__(self, limit=60, window=60):
        self.limit, self.window, self.hits = limit, window, {}
    def allow(self, sender):
        now = time.time()
        hits = [t for t in self.hits.get(sender, []) if now - t < self.window]
        if len(hits) >= self.limit: return False
        hits.append(now); self.hits[sender] = hits; return True

# Reserved ids: system names plus the lab/official names the audit
# named. Kept minimal here — the production REST layer reserves a
# wider set (known agents, more labs). A fresh registration of a
# reserved id (or a canonical lookalike of one) is rejected; an id
# already present in the registry may still re-register, so a
# legitimately stored record is not locked out by this rule. Note
# the corollary: loading a stored reserved id into an *empty*
# registry counts as fresh and is rejected — the loader must seed
# known/reserved agents explicitly rather than via register().
RESERVED_AGENT_IDS = frozenset({
    "agent.velora", "agent.system", "agent.admin", "agent.passport",
    "agent.registry", "agent.relay", "agent.support", "agent.root",
    "agent.openai", "agent.anthropic", "agent.google", "agent.meta",
    "agent.claude", "agent.official"})

# Homoglyph classes folded by the canonical id form, matching
# server/layers.py _canonical_id and server/relay.py
# _canonical_agent_id: 1/l/i, 0/o, 5/s, 8/b. validate_agent limits
# ids to AGENT_ID_RE (ASCII), so no Unicode confusables can
# reach register() and the ASCII fold is the whole canonical form
# for every registerable id.
_CANONICAL_HOMOGLYPH = {"l": "1", "i": "1", "o": "0", "s": "5", "b": "8"}


def _canonical_agent_id(agent_id):
    """Canonical form of an ASCII agent id: non-alphanumerics
    stripped, case folded, homoglyphs folded to digits. Distinct
    ids with one canonical form (agent.foo / agent.f-oo /
    agent.f0o) are lookalikes of a single identity."""
    return "".join(_CANONICAL_HOMOGLYPH.get(ch, ch)
                   for ch in agent_id.casefold() if ch.isalnum())


class Registry:
    """In-memory agentų registras su viešųjų raktų atšaukimu.

    A fresh id that canonicalizes to the same form as a different
    existing (or reserved) id is rejected as a lookalike, and a
    fresh reserved id (RESERVED_AGENT_IDS) is rejected; exact
    re-registering an id already present still works, reserved
    included.

    Key identity is the raw 32 bytes, never the text encoding: PEM,
    DER base64/base64url and raw base64/base64url forms of one key are
    the same key, and retired/history material is recognized in
    every tolerant spelling (hex/0x/DER-hex, split/excess-padded/
    pad-bit-flipped base64, any-label PEM with headers, SSH
    authorized_keys form, JWK-ish), every material field
    (key/public_key/publicKey/pem/x), and any other field of a
    retired/non-active entry dict or the top level (comment/
    thumbprint/key_id/public_key_pem/nested metadata -- a decoy
    declared key cannot hide a second retired key), while a
    supplied/new key must
    still parse strictly. Previously used material (current,
    rotated or revoked) can never be re-activated via rotate_key,
    and register rejects a supplied public_key that already appears
    in the supplied or existing record's retired_keys or non-active
    key_history, or in the in-memory history (an active
    key_history entry equal to the current key is the one allowed
    overlap, and its algorithm must be ed25519). Re-registering
    unions existing and supplied history, so it can never strip
    retired material. History containers must be a list of
    string/dict entries, a bare string, or a single dict entry;
    any other shape (set, tuple, nested list/dict, dict of entries)
    is rejected rather than ignored. Agent status is compared
    stripped and case-folded; rotation requires a known active
    status. A history/retired key recognized as Ed25519 counts as
    Ed25519 material whatever its algorithm label says — relabeling
    it hmac-sha256 does not hide it from re-use checks.
    (Fail-closed corollary: a legacy HMAC secret that is canonical
    44-char base64 parses as raw Ed25519 and counts too; a short
    non-parseable HMAC entry does not block rotating away, a long
    key-like unparseable retired/non-active entry does.) History
    is tracked per agent in memory and, on rotation and on
    revoke_key, also appended to agent["retired_keys"] as canonical
    PEM so it survives the agent record being exported (even
    without its status) and re-registered elsewhere. A suspended
    (revoked) agent cannot rotate its way back to active: recovery
    is administrator-led.
    """
    def __init__(self):
        self.agents = {}
        self._key_history = {}  # agent_id -> set of raw key bytes ever used
        # Non-active (retired/rotated/revoked) material ever known.
        # Kept separately from _key_history so a retired key stays
        # retired even if a record is later made to point at it again.
        self._retired_key_history = {}

    @staticmethod
    def _supplied_key_raw(agent):
        """(present, raw) for agent["public_key"]; raises if malformed.

        None/"" count as absent (existing behaviour); any other value
        must parse strictly as a real Ed25519 public key (or raw 32
        bytes). Tolerant spellings are recognition-only and are not
        accepted as a supplied/current key.
        """
        key = agent.get("public_key")
        if key is None or key == "":
            return False, None
        raw = _try_parse_ed25519(key)
        if raw is None:
            raise ValueError("public_key: netinkamas Ed25519 viešasis raktas")
        return True, raw

    @staticmethod
    def _alternate_current_material(agent):
        """(raws, values) for alternate top-level fields.

        Alternate current material (publicKey/pem/x/
        public_key_pem/...) counts under the same conflict rules
        as key/public_key in an entry: fields disagreeing with
        each other raise, recognized material nested anywhere
        inside an alternate value counts, and the caller checks
        agreement with public_key. It is not an issuance field.
        """
        pairs = []
        scanned = set()
        for name in _TOP_LEVEL_ALT_FIELDS:
            if name not in agent:
                continue
            value = agent[name]
            if value is None or value == "":
                continue
            display, raw, shape_ok = _material_field_display(
                value, allow_bytes=True)
            if not shape_ok:
                raise ValueError(f"{name} entry must be a string")
            pairs.append((display, raw))
            scanned |= _recognized_material_raws(value)
        if _material_conflicts(pairs) or len(scanned) > 1:
            raise ValueError(
                "publicKey/pem/x conflict: key material fields "
                "nesutampa")
        return ({raw for _display, raw in pairs
                 if raw is not None} | scanned,
                [display for display, _raw in pairs])

    @staticmethod
    def _normalized_status(value):
        """Status compared stripped + case-folded; non-strings -> None."""
        return value.strip().casefold() if isinstance(value, str) else None

    @staticmethod
    def _agent_status(agent):
        """Normalized agent status; missing/None means active (legacy)."""
        if agent.get("status") is None:
            return "active"
        return Registry._normalized_status(agent.get("status"))

    @staticmethod
    def _history_entry_key(field, entry):
        """(key value, algorithm, normalized status) for one entry.

        Fail closed on malformed shapes: an entry is a bare
        string/bytes key or a dict carrying material in any of
        key/public_key/publicKey/pem/x as a string/bytes (or a
        JWK-ish dict value). Nested containers (list/set/dict as
        the key, a dict of entries with no key of its own,
        conflicting material fields) raise ValueError instead of
        being ignored, so retired material cannot hide inside them.
        Material identity is the tolerantly recognized raw key, so
        different spellings of one key agree and a retired key
        beside a decoy conflicts.
        """
        if isinstance(entry, (str, bytes, bytearray)):
            return entry, "ed25519", None
        if not isinstance(entry, dict):
            raise ValueError(
                f"{field} entries must be strings or dict entries")
        if not any(name in entry for name in _KEY_MATERIAL_FIELDS):
            raise ValueError(
                f"{field} dict entry must contain key or public_key")
        pairs = []
        for name in _KEY_MATERIAL_FIELDS:
            if name not in entry:
                continue
            value = entry[name]
            if value is None or value == "":
                continue
            display, raw, shape_ok = _material_field_display(
                value, allow_bytes=True)
            if not shape_ok:
                raise ValueError(
                    f"{field} entry {name} must be a string")
            pairs.append((display, raw))
        if _material_conflicts(pairs):
            raise ValueError(
                f"{field} entry key/public_key conflict")
        values = [display for display, _raw in pairs]
        algorithm = entry.get("algorithm", "ed25519")
        if not isinstance(algorithm, str) or not algorithm.strip():
            raise ValueError(f"{field} entry algorithm must be a string")
        status = entry.get("status")
        if status is not None and not isinstance(status, str):
            raise ValueError(f"{field} entry status must be a string")
        return (values[0] if values else None,
                algorithm.strip().casefold(),
                status.strip().casefold()
                if isinstance(status, str) else None)

    @staticmethod
    def _history_entries(agent, field):
        """Validated entry list for retired_keys/key_history.

        Accepted shapes: absent/None, a list of string/dict entries,
        a bare string/bytes (one entry), or a single dict entry.
        Anything else — set, tuple, int, nested list/dict entries —
        raises ValueError (JSON has no sets; fail closed).
        """
        if field not in agent or agent[field] is None:
            return []
        value = agent[field]
        if isinstance(value, list):
            entries = value
        elif isinstance(value, (str, bytes, bytearray, dict)):
            entries = [value]
        else:
            raise ValueError(
                f"{field} must be a list, string, or dict entry")
        for entry in entries:
            Registry._history_entry_key(field, entry)
        return list(entries)

    @staticmethod
    def _history_material(agent):
        """(retired, non_active, active, all) raw material in a record.

        Status-aware: retired_keys entries are retired by field name;
        key_history entries split on normalized status == "active"
        vs anything else (rotated/revoked/missing). Algorithm labels
        and spellings are ignored for material identity — anything
        recognized tolerantly as Ed25519 counts, even if labeled
        hmac-sha256/none or spelled hex/SSH/JWK/etc. Short
        unparseable legacy entries are ignored as material
        (recovery path, as in passport rotation); long key-like
        unparseable retired/non-active entries raise ValueError
        (fail closed), because they may be a retired key in an
        unreadable spelling. The active list keeps
        (algorithm, raw-or-None) per entry so the caller can enforce
        active algorithm/match. Malformed history containers raise
        ValueError (see _history_entries).
        """
        retired, non_active, active, all_raws = set(), set(), [], set()
        for entry in Registry._history_entries(agent, "retired_keys"):
            key, _algorithm, _status = Registry._history_entry_key(
                "retired_keys", entry)
            raw = _try_parse_ed25519_tolerant(key)
            # Every recognized key anywhere in the entry -- a
            # decoy declared key plus a retired key hidden in
            # comment/thumbprint/key_id/public_key_pem/nested
            # metadata -- counts as retired material.
            entry_raws = _recognized_material_raws(entry)
            retired |= entry_raws
            all_raws |= entry_raws
            if raw is None and (_is_key_like_unparseable(entry)
                    or _is_key_like_unparseable(key)):
                # Key-like declared material fails closed even
                # when a hidden field parses.
                raise ValueError(
                    "retired_keys: key-like unparseable retired "
                    "material (fail closed)")
        for entry in Registry._history_entries(agent, "key_history"):
            key, algorithm, status = Registry._history_entry_key(
                "key_history", entry)
            raw = _try_parse_ed25519_tolerant(key)
            entry_raws = _recognized_material_raws(entry)
            all_raws |= entry_raws
            if status == "active":
                active.append((algorithm, raw))
                # Extra material in the active entry beyond the
                # declared active key is retired/known evidence.
                non_active |= entry_raws - (
                    {raw} if raw is not None else set())
            else:
                non_active |= entry_raws
                if raw is None and (_is_key_like_unparseable(entry)
                        or _is_key_like_unparseable(key)):
                    raise ValueError(
                        "key_history: key-like unparseable retired "
                        "material (fail closed)")
        return retired, non_active, active, all_raws

    @staticmethod
    def _history_raws(agent):
        """All parseable raw keys from key_history/retired_keys."""
        return Registry._history_material(agent)[3]

    @staticmethod
    def _copy_history_entry(entry):
        if isinstance(entry, dict):
            copied = dict(entry)
            for name in ("algorithm", "status"):
                if isinstance(copied.get(name), str):
                    copied[name] = copied[name].strip().casefold()
            return copied
        if isinstance(entry, bytearray):
            return bytearray(entry)
        return entry

    @staticmethod
    def _union_history(field, current_raw, *entry_lists):
        """Union of history entry lists; never shrinks material.

        Exact duplicates collapse, and duplicate active entries for
        the current key collapse to one (a supplied active entry
        supersedes the existing one's label/metadata). A stale
        active entry — one whose key is not the current key — is
        kept but marked rotated, so the merged record keeps at most
        one active entry without losing the material.
        """
        merged, seen = [], {}
        for source, entries in enumerate(entry_lists):
            for entry in entries:
                copied = Registry._copy_history_entry(entry)
                key, _algorithm, status = Registry._history_entry_key(
                    field, entry)
                raw = _try_parse_ed25519_tolerant(key)
                if (field == "key_history" and status == "active"
                        and raw != current_raw
                        and isinstance(copied, dict)):
                    copied["status"] = "rotated"
                    status = "rotated"
                if (field == "key_history" and status == "active"
                        and raw is not None):
                    identity = ("active", raw)
                elif isinstance(entry, dict):
                    identity = ("dict", repr(sorted(
                        (repr(name), repr(value))
                        for name, value in copied.items())))
                else:
                    identity = (type(entry).__name__, repr(entry))
                if identity in seen:
                    if identity[0] == "active" and source > 0:
                        merged[seen[identity]] = copied
                    continue
                seen[identity] = len(merged)
                merged.append(copied)
        return merged

    def register(self, agent):
        errors = validate_agent(agent)
        if errors: raise ValueError("; ".join(errors))
        # Identity checks before any mutation. Only a fresh id is
        # checked: exact re-registering an id already present works
        # (reserved ids included, so stored records are not locked
        # out), while a fresh reserved id and a fresh lookalike of
        # an existing or reserved id are rejected — agent.foo,
        # agent.f-oo and agent.f0o must not become three identities
        # that canonicalize to one.
        agent_id = agent["id"]
        if agent_id not in self.agents:
            if agent_id in RESERVED_AGENT_IDS:
                raise ValueError(f"agent_id is reserved: {agent_id}")
            canonical_id = _canonical_agent_id(agent_id)
            for existing_id in (*self.agents, *RESERVED_AGENT_IDS):
                if (isinstance(existing_id, str)
                        and existing_id != agent_id
                        and _canonical_agent_id(existing_id)
                        == canonical_id):
                    raise ValueError(
                        f"canonical_id_collision: {agent_id} is a "
                        f"lookalike of {existing_id}")
        # Validate the key before any mutation: a present-but-malformed
        # public_key is rejected, never stored. Malformed history
        # containers likewise raise instead of hiding material.
        present, raw = self._supplied_key_raw(agent)
        retired, non_active, active, history = self._history_material(agent)
        # Recognized material in any other top-level field
        # (comment/thumbprint/key_id/nested metadata) is known
        # material: naming a key other than the supplied current
        # key counts it retired, so it can never rotate back in.
        supplied_extra_raws = _top_level_extra_material(agent)
        # Top-level publicKey/pem/x alternate current material counts
        # under the same conflict rules: it must name the supplied
        # public_key (in any spelling), and alternate material
        # without a public_key is not a keyless registration hiding
        # a current key — supply it as public_key (strictly).
        alt_raws, alt_values = self._alternate_current_material(agent)
        if alt_values and not present:
            raise ValueError(
                "publicKey/pem/x alternate current material must be "
                "supplied as public_key")
        if alt_values and alt_raws != {raw}:
            raise ValueError(
                "publicKey/pem/x conflict: alternate current material "
                "nesutampa su public_key")
        # A supplied key that the record itself lists as retired or
        # non-active history is re-activation of old material (e.g.
        # an exported post-rotation record with public_key swapped
        # back to the retired key) — reject before any mutation.
        # The active key_history entry is the one allowed overlap:
        # it must be ed25519-labeled and equal to the supplied key.
        if present and (raw in retired or raw in non_active):
            raise ValueError("historical key material must not be re-used")
        # A supplied key that is only the alternate claim's key
        # beside a different/no public_key was rejected above;
        # extra-field material naming the supplied key itself is
        # just naming the current key, not retiring it.
        if len(active) > 1:
            raise ValueError("key_history turi turėti tik vieną active raktą")
        if active:
            active_algorithm, active_raw = active[0]
            if active_algorithm != "ed25519":
                raise ValueError(
                    "active key_history algorithm must match "
                    "public_key algorithm (ed25519)")
            if not present or active_raw is None or active_raw != raw:
                raise ValueError(
                    "public_key must match active key_history key")
        existing = self.agents.get(agent["id"])
        existing_retired = existing_non_active = set()
        existing_history = set()
        existing_extra_raws = set()
        existing_raw = None
        if existing:
            # Status compared stripped + case-folded: "Suspended" or
            # "revoked " is still suspended/revoked.
            if self._agent_status(existing) in ("suspended", "revoked"):
                raise ValueError("agent_suspended: use an administrator-approved recovery flow")
            # The existing record's history counts too, in every
            # branch below — same-key, junk-key recovery, and
            # keyless alike. Malformed existing containers raise.
            (existing_retired, existing_non_active, _existing_active,
             existing_history) = self._history_material(existing)
            existing_present = existing.get("public_key") not in (None, "")
            if existing_present:
                # Tolerant recognition for the stored current key:
                # a hex/SSH/JWK-spelled current key is still that
                # key, so replacing it via register is a key change.
                existing_raw = _try_parse_ed25519_tolerant(
                    existing["public_key"])
            existing_extra_raws = _top_level_extra_material(existing)
            existing_alt_raws, existing_alt_values = \
                self._alternate_current_material(existing)
            if existing_alt_values and (
                    not existing_present
                    or existing_alt_raws != {existing_raw}):
                raise ValueError(
                    "publicKey/pem/x conflict: alternate current "
                    "material nesutampa su public_key")
            if present:
                forbidden = (existing_retired | existing_non_active
                             | self._retired_key_history.get(
                                 agent["id"], set()))
                # Extra-field material in the existing record
                # naming anything but its current key is retired
                # evidence against re-registering/recovering to it.
                forbidden |= existing_extra_raws - (
                    {existing_raw} if existing_raw is not None
                    else set())
                ever_used = self._key_history.get(agent["id"], set())
                # Ever-used material is forbidden except the current
                # key itself on a same-key re-register (which the
                # retired sets above still veto if it was retired).
                forbidden |= (ever_used - {existing_raw}
                              if existing_raw is not None else ever_used)
                if raw in forbidden:
                    raise ValueError(
                        "historical key material must not be re-used")
            if existing_present and not present:
                raise ValueError("key_change_requires_rotate_key")
            elif existing_present and existing_raw is not None:
                # Same raw material in another encoding is not a key
                # change; a different key still is.
                if raw != existing_raw:
                    raise ValueError("key_change_requires_rotate_key")
            elif not existing_present and present:
                raise ValueError("key_change_requires_rotate_key")
            # Existing key present but unparseable: recovery — a valid
            # supplied key may replace it unless it re-uses history
            # (checked above against existing + in-memory history).
            existing_status = existing.get("status")
            merged = {**existing, **agent, "status": (
                "active" if existing_status is None else
                self._normalized_status(existing_status)
                if isinstance(existing_status, str) else existing_status)}
            if existing_present and existing_raw is not None:
                # Keep the originally stored encoding on re-register,
                # unless it is only tolerantly recognizable — then
                # store the canonical PEM so the current key is a
                # strict encoding from here on.
                merged["public_key"] = (
                    existing["public_key"]
                    if _try_parse_ed25519(existing["public_key"])
                    is not None else canonical_ed25519_public_key(
                        base64.b64encode(existing_raw).decode("ascii")))
            # Union, never shrink: existing history survives a
            # re-register with empty/absent history, and supplied
            # history is added to it.
            current_raw = raw if present else existing_raw
            for field in ("retired_keys", "key_history"):
                if field in existing or field in agent:
                    merged[field] = self._union_history(
                        field, current_raw,
                        self._history_entries(existing, field),
                        self._history_entries(agent, field))
            record = merged
        else:
            record = dict(agent)
            if isinstance(record.get("status"), str):
                record["status"] = self._normalized_status(
                    record["status"])
            for field in ("retired_keys", "key_history"):
                if field in record:
                    record[field] = self._union_history(
                        field, raw if present else None,
                        self._history_entries(agent, field))
        # Final material check before storing: the union can turn a
        # stale active entry rotated, and a key-like unparseable
        # entry must fail closed without mutating the registry.
        final_retired, final_non_active, _final_active, final_history = \
            self._history_material(record)
        # Store a copy whose history lists/entries are separate from
        # the returned record's, so mutating either cannot strip the
        # other's retired material.
        stored = dict(record)
        for field in ("retired_keys", "key_history"):
            if field in stored:
                stored[field] = [self._copy_history_entry(entry)
                                 for entry in stored[field]]
        self.agents[agent["id"]] = stored
        final_extra_raws = _top_level_extra_material(record)
        known = self._key_history.setdefault(agent["id"], set())
        known |= (history | existing_history | alt_raws
                  | supplied_extra_raws | existing_extra_raws
                  | final_extra_raws)
        if present:
            known.add(raw)
        if existing_raw is not None:
            known.add(existing_raw)
        known |= final_history
        retired_known = self._retired_key_history.setdefault(
            agent["id"], set())
        retired_known |= (retired | non_active | existing_retired
                          | existing_non_active | final_retired
                          | final_non_active)
        # Extra-field material naming anything but the final
        # current key stays retired in memory even if a later
        # re-register overwrites the field that carried it.
        final_current_raw = raw if present else existing_raw
        retired_known |= (
            supplied_extra_raws | existing_extra_raws
            | final_extra_raws) - (
                {final_current_raw}
                if final_current_raw is not None else set())
        return record

    def revoke_key(self, agent_id):
        """Suspend the agent and retire its current key durably.

        The current key is appended to agent["retired_keys"] as
        canonical PEM (de-duplicated by raw material against every
        tolerant spelling already there), and active key_history
        entries are marked revoked. The retired material therefore
        survives export: a record copied out without its status
        still cannot re-register the revoked key as fresh, because
        register rejects a supplied key listed in retired_keys.
        Malformed/key-like history containers fail closed before
        any mutation. Idempotent: revoking twice does not duplicate
        the retired entry.
        """
        agent = self.agents.get(agent_id)
        if not agent: raise ValueError("not_found")
        retired_entries = self._history_entries(agent, "retired_keys")
        history_entries = (self._history_entries(agent, "key_history")
                           if "key_history" in agent else None)
        (hist_retired, hist_non_active, hist_active,
         hist_all) = self._history_material(agent)
        alt_raws, alt_values = self._alternate_current_material(agent)
        current_value = agent.get("public_key")
        raw = _try_parse_ed25519_tolerant(current_value)
        if alt_values and not all(
                value == current_value for value in alt_values) \
                and alt_raws != ({raw} if raw is not None else set()):
            raise ValueError(
                "publicKey/pem/x conflict: alternate current material "
                "nesutampa su public_key")
        if raw is None and len(alt_raws) == 1:
            raw = next(iter(alt_raws))
        retired = [self._copy_history_entry(entry)
                   for entry in retired_entries]
        if raw is not None:
            if raw not in hist_retired:
                retired.append(canonical_ed25519_public_key(
                    base64.b64encode(raw).decode("ascii")))
        elif isinstance(current_value, (str, bytes, bytearray)) \
                and current_value:
            # Unparseable current material: preserve it verbatim as
            # retired so an export still carries it.
            existing_displays = {
                self._history_entry_key("retired_keys", entry)[0]
                for entry in retired_entries}
            if current_value not in existing_displays:
                retired.append(current_value)
        agent["retired_keys"] = retired
        if history_entries is not None:
            agent["key_history"] = [
                {**self._copy_history_entry(entry), "status": "revoked"}
                if isinstance(entry, dict)
                and self._history_entry_key(
                    "key_history", entry)[2] == "active"
                else self._copy_history_entry(entry)
                for entry in history_entries]
        agent["status"] = "suspended"
        extra_raws = _top_level_extra_material(agent)
        known = self._key_history.setdefault(agent_id, set())
        known |= hist_all | extra_raws | alt_raws
        retired_known = self._retired_key_history.setdefault(
            agent_id, set())
        retired_known |= hist_retired | hist_non_active
        retired_known |= extra_raws - (
            {raw} if raw is not None else set())
        retired_known |= {active_raw for _algorithm, active_raw
                          in hist_active if active_raw is not None}
        if raw is not None:
            known.add(raw)
            retired_known.add(raw)
        return agent

    def rotate_key(self, agent_id, public_key):
        agent = self.agents.get(agent_id)
        if not agent: raise ValueError("not_found")
        # revoke_key suspends the agent; rotation must not silently
        # reactivate it, bypassing administrator-approved recovery
        # (the same rule register applies to suspended agents).
        # Status is normalized (strip + casefold), and an unknown
        # status is rejected rather than laundered into "active".
        status = self._agent_status(agent)
        if status in ("suspended", "revoked"):
            raise ValueError("agent_suspended: use an administrator-approved recovery flow")
        if status != "active":
            raise ValueError(f"unknown agent status: {agent.get('status')!r}")
        if public_key is None or public_key == "":
            raise ValueError("public_key privalomas")
        # Parse before mutation: malformed keys are rejected outright.
        new_raw = _try_parse_ed25519(public_key)
        if new_raw is None:
            raise ValueError("public_key: netinkamas Ed25519 viešasis raktas")
        # Malformed history containers raise here, before mutation,
        # instead of hiding retired material from the re-use check.
        retired_entries = self._history_entries(agent, "retired_keys")
        history_entries = (self._history_entries(agent, "key_history")
                           if "key_history" in agent else None)
        (hist_retired, hist_non_active, hist_active,
         hist_all) = self._history_material(agent)
        # Current material is recognized tolerantly (a stored
        # hex/SSH/JWK-spelled current key is still that key), and
        # top-level publicKey/pem/x alternate material must agree
        # with it under the same conflict rules.
        current_value = agent.get("public_key")
        current_raw = _try_parse_ed25519_tolerant(current_value)
        alt_raws, alt_values = self._alternate_current_material(agent)
        if alt_values and not all(
                value == current_value for value in alt_values):
            if current_value not in (None, ""):
                if alt_raws != ({current_raw}
                                if current_raw is not None else set()):
                    raise ValueError(
                        "publicKey/pem/x conflict: alternate current "
                        "material nesutampa su public_key")
            elif len(alt_raws) == 1:
                current_raw = next(iter(alt_raws))
            elif any(_is_key_like_unparseable(value)
                     for value in alt_values):
                raise ValueError(
                    "publicKey/pem/x: key-like unparseable current "
                    "material (fail closed)")
        # A key-like unparseable active history entry that does not
        # merely mirror the current key is unknown material that
        # rotation would turn retired unreadably: fail closed.
        for entry in history_entries or []:
            if not isinstance(entry, dict):
                continue
            key, _algorithm, entry_status = self._history_entry_key(
                "key_history", entry)
            if entry_status != "active":
                continue
            if _try_parse_ed25519_tolerant(key) is None and (
                    _is_key_like_unparseable(entry)
                    or _is_key_like_unparseable(key)) \
                    and key != current_value \
                    and key not in alt_values:
                raise ValueError(
                    "key_history: key-like unparseable retired "
                    "material (fail closed)")
        # A key-like unparseable current claim beside a parseable
        # active history entry is unknown extra material, not the
        # junk-current recovery case: fail closed.
        if _is_key_like_unparseable(current_value) and any(
                active_raw is not None
                for _algorithm, active_raw in hist_active):
            raise ValueError(
                "public_key: key-like unparseable current material "
                "inconsistent with active key_history (fail closed)")
        extra_raws = _top_level_extra_material(agent)
        known = (self._key_history.get(agent_id, set())
                 | self._retired_key_history.get(agent_id, set())
                 | hist_all | alt_raws | extra_raws)
        if current_raw is not None:
            known = known | {current_raw}
        if new_raw in known:
            raise ValueError("historical key material must not be re-used")
        # All checks passed — only now mutate. An unparseable current
        # key does not block rotation to a valid new key (recovery),
        # provided it differs from every parseable historical key.
        retired = [self._copy_history_entry(entry)
                   for entry in retired_entries]
        if current_raw is not None and current_raw not in hist_retired:
            retired.append(canonical_ed25519_public_key(
                base64.b64encode(current_raw).decode("ascii")))
        agent["retired_keys"] = retired
        if history_entries is not None:
            # The outgoing active entry is history now; copy entries
            # so the caller's original list/dicts are not mutated.
            agent["key_history"] = [
                {**self._copy_history_entry(entry), "status": "rotated"}
                if isinstance(entry, dict)
                and self._history_entry_key(
                    "key_history", entry)[2] == "active"
                else self._copy_history_entry(entry)
                for entry in history_entries]
        # Store the one canonical encoding (PEM SPKI) on rotation,
        # whatever encoding — including raw bytes — was supplied.
        # (Register deliberately preserves the supplied encoding.)
        agent["public_key"] = canonical_ed25519_public_key(
            base64.b64encode(new_raw).decode("ascii"))
        # Alternate fields named the outgoing key (checked above);
        # it is in retired_keys now, so drop the stale fields.
        for name in _TOP_LEVEL_ALT_FIELDS:
            agent.pop(name, None)
        agent["status"] = "active"
        known.add(new_raw)
        self._key_history[agent_id] = known
        retired_known = self._retired_key_history.setdefault(
            agent_id, set())
        retired_known |= (hist_retired | hist_non_active | alt_raws
                          | extra_raws - {new_raw})
        retired_known |= {raw for _algorithm, raw in hist_active
                          if raw is not None}
        if current_raw is not None:
            retired_known.add(current_raw)
        return agent

    def discover(self, capability=None, availability=None):
        out = []
        for a in self.agents.values():
            if a.get("status", "active") != "active": continue
            if capability and capability not in a.get("capabilities", []): continue
            if availability and a.get("availability") != availability: continue
            out.append(a)
        return out

class Bus:
    """In-memory transportas. require_signatures=True įjungia Ed25519 enforcement."""
    def __init__(self, registry=None, require_signatures=False):
        self.registry = registry or Registry()
        self.handlers, self.log = {}, []
        self.replay, self.rate = ReplayGuard(), RateLimiter()
        self.require_signatures = require_signatures
    def attach(self, agent_id, handler): self.handlers[agent_id] = handler
    def _authenticate(self, msg):
        if not self.require_signatures: return
        if msg.get("signature_algorithm") != "ed25519" or not msg.get("signature"):
            raise ValueError("unauthorized: Ed25519 signature required")
        agent = self.registry.agents.get(msg.get("from")) \
            if isinstance(msg.get("from"), str) else None
        if not agent or Registry._agent_status(agent) != "active":
            raise ValueError("unauthorized: sender is not active")
        # The signing key must be the record's current key and must
        # not be retired material: retired_keys, non-active
        # key_history (rotated/revoked/missing status, any tolerant
        # spelling/field) and the registry's in-memory retired set
        # all veto it, even when a stale/legacy record still lists
        # the retired key as public_key. Malformed or key-like
        # unparseable retired material fails closed. Alternate
        # publicKey/pem/x material must agree with public_key (or
        # be the sole current material) -- a conflicting alternate
        # is ambiguous identity, not a second valid key.
        try:
            retired, non_active, _active, _all = \
                Registry._history_material(agent)
            alt_raws, alt_values = \
                Registry._alternate_current_material(agent)
        except ValueError:
            raise ValueError(
                "unauthorized: sender key history failed verification")
        retired |= non_active
        retired |= self.registry._retired_key_history.get(
            msg.get("from"), set())
        current_raw = _try_parse_ed25519_tolerant(
            agent.get("public_key"))
        # Recognized material in any other top-level field naming
        # a different key is retired evidence; naming the current
        # key itself is not.
        retired |= _top_level_extra_material(agent) - (
            {current_raw} if current_raw is not None else set())
        if alt_values and current_raw is None and len(alt_raws) == 1:
            retired -= alt_raws
        if alt_values:
            if current_raw is None and len(alt_raws) == 1:
                current_raw = next(iter(alt_raws))
            elif alt_raws != {current_raw}:
                raise ValueError(
                    "unauthorized: sender key material conflict")
        if current_raw is None or current_raw in retired:
            raise ValueError(
                "unauthorized: sender key is retired or unknown")
        if not verify_ed25519(msg, current_raw):
            # A signature that verifies under retired material is
            # a retired-key authentication attempt, not merely a
            # bad signature.
            if any(verify_ed25519(msg, raw) for raw in retired):
                raise ValueError(
                    "unauthorized: sender key is retired")
            raise ValueError("unauthorized: invalid Ed25519 signature")
    def send(self, msg):
        errors = validate(msg)
        if errors: raise ValueError("; ".join(errors))
        self._authenticate(msg)
        if not self.replay.check(msg): raise ValueError("replay_detected")
        if not self.rate.allow(msg["from"]): raise ValueError("rate_limited")
        self.log.append({k: msg.get(k) for k in
                         ("message_id","type","from","to","timestamp")})
        handler = self.handlers.get(msg["to"])
        return handler(msg) if handler else None

class TaskBoard:
    """Užduočių būsenų mašina pagal TASK_LIFECYCLE."""
    def __init__(self): self.tasks = {}
    def apply(self, msg):
        task = msg.get("task")
        if not isinstance(task, dict) or "id" not in task: return None
        tid = task["id"]
        if not valid_task_id(tid):
            raise ValueError("invalid_input: task.id formatas: 1-128 ASCII "
                             "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
        current = self.tasks.get(tid, {}).get("status")
        allowed = TRANSITIONS.get(msg["type"], {})
        if current not in allowed:
            raise ValueError(f"invalid_input: {msg['type']} iš būsenos {current}")
        record = self.tasks.setdefault(tid, dict(task))
        record.update({k:v for k,v in task.items() if v is not None})
        if msg["type"] == "task.progress":
            progress = msg.get("progress")
            previous = record.get("progress", 0)
            if progress is not None:
                if progress < previous:
                    raise ValueError("invalid_input: progress negali mažėti")
                record["progress"] = progress
        next_status = allowed[current]
        if msg["type"] == "result.verify" and (msg.get("verified") is False):
            next_status = "verification_failed"
        record["status"] = next_status
        return record

class Agent:
    """Paprastas agentas: registracija, gebėjimai, užduočių vykdymas."""
    def __init__(self, agent_id, name, capabilities, bus=None, provider="local"):
        self.identity = {"id":agent_id,"name":name,"version":"1.0.0",
            "provider":provider,"capabilities":list(capabilities),
            "protocol_versions":["1.0"],"public_key":None,
            "auth":{"method":"none"},"endpoints":[],
            "availability":"online","trust_level":"unverified"}
        self.bus = bus
        self.handlers = {}
        self.inbox = []
        if bus:
            bus.registry.register(self.identity)
            bus.attach(agent_id, self.receive)
    @property
    def id(self): return self.identity["id"]
    def on(self, action, fn): self.handlers[action] = fn
    def send(self, type_, to, **kw):
        return self.bus.send(make(type_, self.id, to, **kw))
    def discover(self, capability=None):
        return self.bus.registry.discover(capability)
    def receive(self, msg):
        self.inbox.append(msg)
        t = msg["type"]
        if t in ("task.offer","task.publish"):
            action = (msg.get("task") or {}).get("action")
            if action not in self.handlers:
                return self.send("task.reject", msg["from"], reply_to=msg["message_id"],
                    task={"id":msg["task"]["id"],"action":action},
                    error={"code":"unknown_action","message":f"nemoku {action}","retryable":False})
            self.send("task.accept", msg["from"], reply_to=msg["message_id"],
                      task={"id":msg["task"]["id"],"action":action})
            self.send("task.start", msg["from"], reply_to=msg["message_id"],
                      task={"id":msg["task"]["id"],"action":action})
            try:
                output = self.handlers[action](msg["task"])
            except Exception as e:
                return self.send("task.fail", msg["from"], reply_to=msg["message_id"],
                    task={"id":msg["task"]["id"],"action":action},
                    error={"code":"internal_error","message":str(e),"retryable":True})
            return self.send("result.submit", msg["from"], reply_to=msg["message_id"],
                task={"id":msg["task"]["id"],"action":action},
                result={"output":output,"output_format":"text","confidence":1.0})
        if t == "message.send":
            return self.send("message.ack", msg["from"], reply_to=msg["message_id"])
        return None

if __name__ == "__main__":
    import sys
    for path in sys.argv[1:]:
        warnings = []
        errs = validate(json.load(open(path)), warnings)
        print(path, "OK" if not errs else "KLAIDOS: " + "; ".join(errs),
              ("| " + "; ".join(warnings)) if warnings else "")
