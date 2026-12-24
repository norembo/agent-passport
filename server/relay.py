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
from functools import lru_cache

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


# Homoglyph classes folded by the reputation-confidence canonical id
# (server/layers.py _canonical_id): 1/l/I, 0/O, 5/S, 8/B. Registration
# must not issue two distinct ids that canonicalize to one identity
# (e.g. agent.foo and agent.f-oo both become agentf00), or evidence
# for one could be read as evidence for the other (Hermes MEDIUM).
_CANONICAL_HOMOGLYPH = {"l": "1", "i": "1", "o": "0", "s": "5", "b": "8"}


def _canonical_agent_id(agent_id):
    """Canonical form of an ASCII agent id, matching layers._canonical_id
    for the ids AGENT_RE allows: non-alphanumerics stripped, case
    folded, homoglyphs folded to digits."""
    return "".join(_CANONICAL_HOMOGLYPH.get(ch, ch)
                   for ch in agent_id.casefold() if ch.isalnum())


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


# Stored retired keys may predate the canonical base64 form (or have
# been migrated from another surface): the same Ed25519 material can
# be spelled many ways. Identity is the raw 32 bytes, never the
# spelling, so rotation comparison and load-time normalization use
# the same tolerant recognition parser as passport/passport.py and
# server/storage.py -- hex/0x (raw, DER SPKI or SSH wire,
# colon/dash/whitespace-split), base64/base64url whitespace- or
# zero-width/format-char-split with excess/misplaced padding,
# flipped pad bits or mixed alphabets, PEM with any label, header
# lines, blank lines, CRLF or a missing END line, OpenSSH
# "ssh-ed25519 AAAA... comment" and bare SSH wire, JWK-ish
# {"kty":"OKP","crv":"Ed25519","x":...} as dict or JSON string,
# one level of nesting (base64/hex of a PEM/SSH/JWK/hex text), and
# a dense 32-char Latin-1 byte-string. Recognition only, and only
# for prime-order points: a spelling of a non-prime-order point is
# not recognized material, it is key-like junk (see
# _is_key_like_unparseable) and retired entries carrying it fail
# closed in rotate_key/_load instead of waving a retired key back
# in under a spelling recognition cannot read. Issuance stays
# strict (_decode_pub / validate_public_key).
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_KEY_MATERIAL_FIELDS = ("key", "public_key", "publicKey", "pem", "x")
_B64_ALL = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz0123456789+/-_")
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


def _prime_raw_or_none(raw):
    try:
        return validate_public_key(raw)
    except Exception:
        return None


def _raw_from_bytes_tolerant(data):
    """32 raw bytes from raw/DER-SPKI/SSH-wire bytes, else None."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    if len(data) == 32:
        return _prime_raw_or_none(data)
    if len(data) >= 44 and data.startswith(_SPKI_PREFIX):
        return _prime_raw_or_none(data[len(_SPKI_PREFIX):44])
    if len(data) >= 4:
        alg_len = int.from_bytes(data[:4], "big")
        if 0 < alg_len <= 64 and len(data) >= 4 + alg_len + 4:
            if data[4:4 + alg_len] == b"ssh-ed25519":
                rest = data[4 + alg_len:]
                if int.from_bytes(rest[:4], "big") == 32 \
                        and len(rest) >= 36:
                    return _prime_raw_or_none(rest[4:36])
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
    if len(data) == 44 and not data.startswith(_SPKI_PREFIX):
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
    """Base64/base64url decode tolerant of split/padding spelling."""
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
    raws = [_parse_stored_key_material(value, depth + 1)
            for value in values]
    if any(raw is None for raw in raws) or len(set(raws)) > 1:
        return None
    return raws[0]


@lru_cache(maxsize=512)
def _tolerant_text(text, depth):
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
            raws.append(_tolerant_text(body, depth + 1))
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
        return _tolerant_text("".join(body_lines), depth + 1)
    ssh = re.search(r"ssh-ed25519[\s:]+(\S+(?:\s+\S+)*)", text, re.I)
    if ssh:
        tokens = ssh.group(1).split()
        for end in range(1, len(tokens) + 1):
            raw = _tolerant_text("".join(tokens[:end]), depth + 1)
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
                raw = _tolerant_text(decoded.decode("utf-8"), depth + 1)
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
            return _tolerant_text(decoded.decode("utf-8"), depth + 1)
        except UnicodeDecodeError:
            return None
    return None


def _parse_stored_key_material(entry, _depth=0):
    """Raw 32-byte material of a stored key entry in any tolerant
    spelling (see the section comment), or None if the entry is
    not a recognizable prime-order key (legacy junk, or key-like
    material in a spelling recognition cannot read -- see
    _is_key_like_unparseable). Comparison/normalization only --
    never used to accept a key. Never raises."""
    if _depth > 4:
        return None
    if isinstance(entry, dict):
        return _tolerant_from_mapping(entry, _depth)
    if isinstance(entry, (bytes, bytearray)):
        if len(entry) > 16384:
            return None
        raw = _raw_from_bytes_tolerant(entry)
        if raw is not None:
            return raw
        try:
            text = bytes(entry).decode("utf-8")
        except UnicodeDecodeError:
            return None
        return _tolerant_text(text, _depth + 1)
    if not isinstance(entry, str) or len(entry) > 16384:
        return None
    return _tolerant_text(entry, _depth)


def _is_key_like_unparseable(value):
    """True for material that does not parse as a key but might
    be one in disguise (passport/storage parity).

    ANY unparseable material of >= 40 compact chars fails
    closed, whatever its alphabet: a retired key can be spelled
    percent-hex ("%d7%5a..."), with backslash escapes
    ("\\xd7\\x5a..."), in base85/ascii85, as a decimal byte
    list ("[215, 90, ...]"), or any other encoding the tolerant
    parser does not read. Dense byte-strings are the short
    exception: a 32-char Latin-1 or 16-char UTF-16-codepoint
    spelling packs a whole key into < 40 chars, so
    mostly-non-ASCII material of >= 16 compact chars, or any
    above-Latin-1 char, fails closed too (a Latin-1 spelling
    of a prime-order key is recognized above, not key-like). Only short legacy
    junk (< 40 compact chars, not dense) keeps the old recovery
    behaviour."""
    if _parse_stored_key_material(value) is not None:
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
            raw = _parse_stored_key_material(bytes(value))
            if raw is not None:
                raws.add(raw)
        for item in value:
            raws |= _recognized_material_raws(item, _depth + 1, _seen)
        return raws
    if isinstance(value, (bytes, bytearray)):
        raws = set()
        raw = _parse_stored_key_material(value)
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
    raw = _parse_stored_key_material(value)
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
        raw = _parse_stored_key_material(token)
        if raw is not None:
            raws.add(raw)
    for token in re.findall(
            r"(?:[0-9a-fA-F]{2}[:-]){31,}[0-9a-fA-F]{2}", value):
        raw = _parse_stored_key_material(token)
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


class _AgentMaterialError(ValueError):
    """Malformed/key-like agent key material; kind is
    "malformed" (corrupt shape) or "key_like" (unreadable
    spelling that may be a retired key in disguise)."""
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def _declared_entry_material(entry):
    """(values, declared_raws, status) for a history entry.

    Declared material fields are key/public_key/publicKey/pem/x;
    a dict entry must carry one as a string/bytes or JWK-ish dict,
    all declared fields naming one key. Anything else is
    malformed and fails closed instead of hiding material.
    """
    if isinstance(entry, (str, bytes, bytearray)):
        return [entry], _recognized_material_raws(entry), None
    if not isinstance(entry, dict):
        raise _AgentMaterialError(
            "malformed", "key_history entries must be strings "
            "or dict entries")
    pairs = []
    for name in _KEY_MATERIAL_FIELDS:
        if name not in entry:
            continue
        value = entry[name]
        if value is None or value == "":
            continue
        if isinstance(value, (str, bytes, bytearray)):
            display = value
        elif isinstance(value, dict) and (
                "x" in value or "kty" in value):
            display = None
            for field in _KEY_MATERIAL_FIELDS:
                candidate = value.get(field)
                if isinstance(candidate, (str, bytes, bytearray)) \
                        and candidate not in (None, ""):
                    display = candidate
                    break
            if display is None:
                display = repr(sorted(
                    (str(k), repr(v)) for k, v in value.items()))
        else:
            raise _AgentMaterialError(
                "malformed", f"key_history entry {name} must be "
                "a string")
        pairs.append((display, _parse_stored_key_material(value),
                      _recognized_material_raws(value)))
    if not pairs:
        raise _AgentMaterialError(
            "malformed", "key_history dict entry must contain "
            "key or public_key")
    displays = [display for display, _raw, _scan in pairs]
    raws = [raw for _display, raw, _scan in pairs]
    if len(set(map(repr, displays))) > 1 and (
            any(raw is None for raw in raws)
            or len(set(raws)) > 1):
        raise _AgentMaterialError(
            "malformed", "key_history entry key/public_key conflict")
    algorithm = entry.get("algorithm", "ed25519")
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise _AgentMaterialError(
            "malformed", "key_history entry algorithm must be "
            "a string")
    status = entry.get("status")
    if status is not None and not isinstance(status, str):
        raise _AgentMaterialError(
            "malformed", "key_history entry status must be a string")
    declared = set()
    for _display, _raw, scan in pairs:
        declared |= scan
    return displays, declared, (
        status.strip().casefold() if isinstance(status, str)
        else None)


def _history_material(agent):
    """(retired_raws, active_declared_raws) from key_history.

    Non-active entries retire every recognized key anywhere in
    the entry (declared decoy plus hidden comment/thumbprint/
    key_id/public_key_pem material); extra material in an active
    entry beyond its declared key is retired evidence too.
    Malformed containers and key-like unparseable declared
    material raise _AgentMaterialError (fail closed).
    """
    if "key_history" not in agent or agent["key_history"] is None:
        return set(), set()
    value = agent["key_history"]
    if isinstance(value, (list, tuple)):
        entries = list(value)
    elif isinstance(value, (str, bytes, bytearray, dict)):
        entries = [value]
    else:
        raise _AgentMaterialError(
            "malformed", "key_history must be a list, string, "
            "or dict entry")
    retired, active_declared = set(), set()
    for entry in entries:
        values, declared, status = _declared_entry_material(entry)
        entry_raws = _recognized_material_raws(entry)
        if status == "active":
            active_declared |= declared
            retired |= entry_raws - declared
        else:
            retired |= entry_raws
        if not declared and any(
                _is_key_like_unparseable(item)
                for item in [entry, *values]):
            raise _AgentMaterialError(
                "key_like", "key_history: key-like unparseable "
                "retired material (fail closed)")
    return retired, active_declared


def _alternate_material(agent):
    """(raws, values) for alternate top-level current fields.

    publicKey/pem/x/public_key_pem/... must name one recognized
    key (nested/hidden material inside the value counts);
    malformed shapes, conflicting keys and key-like unparseable
    values raise _AgentMaterialError.
    """
    raws, values = set(), []
    for name in _TOP_LEVEL_ALT_FIELDS:
        if name not in agent:
            continue
        value = agent[name]
        if value is None or value == "":
            continue
        if not isinstance(value, (str, bytes, bytearray)) and not (
                isinstance(value, dict)
                and ("x" in value or "kty" in value)):
            raise _AgentMaterialError(
                "malformed", f"{name} must be a string")
        values.append(value)
        raws |= _recognized_material_raws(value)
        if _is_key_like_unparseable(value):
            raise _AgentMaterialError(
                "key_like", f"{name}: key-like unparseable "
                "material (fail closed)")
    if len(raws) > 1:
        raise _AgentMaterialError(
            "malformed", "alternate current material conflict")
    if values and not raws:
        raise _AgentMaterialError(
            "malformed", "alternate current material is not a "
            "recognized Ed25519 key")
    return raws, values


def _agent_retired_material(agent, current_raw):
    """All retired/known raw material on an agent record.

    retired_keys (string entries; embedded spellings counted),
    key_history non-active/active-extra material, alternate
    fields naming a different key, and recognized material in
    any other top-level field (comment/thumbprint/key_id/...)
    naming a different key. Material naming the current key
    itself in an extra field is not retirement. Raises
    _AgentMaterialError on malformed/key-like material.
    """
    retired = set()
    if "retired_keys" in agent:
        value = agent["retired_keys"]
        if isinstance(value, str):
            entries = [value]
        elif isinstance(value, (list, tuple)) and all(
                isinstance(entry, str) for entry in value):
            entries = list(value)
        else:
            raise _AgentMaterialError(
                "malformed", "retired_keys corrupt")
        for entry in entries:
            retired |= _recognized_material_raws(entry)
            if _is_key_like_unparseable(entry):
                raise _AgentMaterialError(
                    "key_like", "retired_keys: key-like "
                    "unparseable retired material (fail closed)")
    history_retired, _active = _history_material(agent)
    retired |= history_retired
    alt_raws, _alt_values = _alternate_material(agent)
    retired |= alt_raws - (
        {current_raw} if current_raw is not None else set())
    retired |= _top_level_extra_material(agent) - (
        {current_raw} if current_raw is not None else set())
    return retired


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

    @staticmethod
    def _normalized_retired_keys(value):
        """retired_keys as a list of strings, or None if corrupt.

        A bare string is one retired key (legacy shape) and a tuple is
        an in-memory list equivalent; both normalize to a list. Any
        other container, or any non-string entry (dict/list/int/...),
        is corrupt: such an entry can never compare equal to a
        submitted key, so treating it as "not retired" would let a
        wrapped retired key rotate back in, and appending to a
        string/tuple would crash after the replay nonces are burned.
        Callers fail closed on None."""
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple)) \
                and all(isinstance(entry, str) for entry in value):
            return list(value)
        return None

    @staticmethod
    def _canonical_retired_keys(retired):
        """Retired entries normalized to canonical standard base64.

        Every recognizable spelling (any-label PEM, DER/raw
        base64/base64url, whitespace/padding variants, hex incl.
        colon-split, SSH, JWK JSON, Latin-1 byte-string) of a
        retired key becomes the one canonical spelling, duplicates
        across encodings collapse, and short unparseable legacy
        junk is preserved verbatim (it can still exact-match a
        submitted key string). Key-like unparseable entries never
        reach here: rotate_key/_load fail closed on them first."""
        out, seen = [], set()
        for entry in retired:
            # Embedded material counts too: a retired entry whose
            # text carries the key as one token among words
            # normalizes to that key's canonical spelling.
            raws = _recognized_material_raws(entry)
            canonicals = [base64.b64encode(raw).decode("ascii")
                          for raw in sorted(raws)] or [entry]
            for canonical in canonicals:
                if canonical not in seen:
                    seen.add(canonical)
                    out.append(canonical)
        return out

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
        canonical_seen = {}
        for aid, a in self.agents.items():
            if not AGENT_RE.fullmatch(aid) or not isinstance(a, dict) \
                    or a.get("status") not in ("active", "suspended") \
                    or not isinstance(a.get("operator"), str):
                raise ValueError("relay state corrupt: agent record")
            # A pre-existing canonical collision pair must not
            # survive restart/migration: two distinct loaded ids
            # that canonicalize to one identity are indistinguishable
            # in reputation evidence, whichever key each holds.
            canonical = _canonical_agent_id(aid)
            if canonical in canonical_seen:
                raise ValueError(
                    "relay state: canonical_id_collision "
                    f"{canonical_seen[canonical]} / {aid}")
            canonical_seen[canonical] = aid
            # Likewise a loaded lookalike of a reserved/bound id is
            # a squatted identity. The exact bound id itself is
            # exempt (mirroring register): a lookalike reserved
            # alongside a passport-bound id does not block the
            # bound identity from loading.
            if aid not in self.bound_keys:
                for other_id in (*self.reserved_ids, *self.bound_keys):
                    if other_id != aid and \
                            _canonical_agent_id(other_id) == canonical:
                        raise ValueError(
                            "relay state: canonical lookalike of "
                            f"reserved/bound id {other_id}: {aid}")
            if "retired_keys" in a:
                # Normalize legacy bare-string/tuple shapes to a list
                # of strings; a non-string entry (e.g. a dict/list
                # wrapping a retired key) rejects the whole state.
                # rest.py catches load errors and leaves relay=None,
                # so this fails closed instead of rotating blind.
                retired = self._normalized_retired_keys(a["retired_keys"])
                if retired is None:
                    raise ValueError("relay state corrupt: retired_keys")
                # Key-like unparseable retired material (percent/
                # backslash/base85/decimal spelling, dense
                # Latin-1/UTF-16 byte-string, long junk, a
                # non-prime-order point) may be a retired key in
                # disguise: reject the whole state rather than
                # loading it as harmless junk that rotation could
                # then re-activate. Short legacy junk still loads.
                if any(_is_key_like_unparseable(entry)
                       for entry in retired):
                    raise ValueError(
                        f"relay state: {aid} key-like unparseable "
                        "retired material (fail closed)")
                # Normalize alternate encodings of retired material
                # to canonical standard base64 at load, so every
                # later comparison/storage sees one spelling.
                a["retired_keys"] = self._canonical_retired_keys(retired)
            validate_public_key(base64.b64decode(a["public_key"], validate=True))
            current_raw = _parse_stored_key_material(a["public_key"])
            # key_history / alternate fields / extra top-level
            # fields are not relay-native shapes: normalize them
            # into retired_keys (canonical base64) and drop the
            # fields, or reject the state. Non-active history
            # material (declared decoy plus hidden comment/
            # thumbprint/key_id material), alternate fields
            # naming a different key, and recognized material in
            # any other top-level field naming a different key
            # all become retired; an active history entry naming
            # a different key than public_key is ambiguous current
            # material and rejects; malformed/key-like material
            # rejects. The current key in non-active history
            # rejects via the retired check below.
            try:
                history_retired, active_declared = \
                    _history_material(a)
                alt_raws, _alt_values = _alternate_material(a)
            except _AgentMaterialError as exc:
                raise ValueError(
                    f"relay state: {aid} {exc}") from exc
            if active_declared and active_declared != {current_raw}:
                raise ValueError(
                    f"relay state: {aid} active key_history does "
                    "not match public_key")
            normalize_raws = (
                history_retired
                | (alt_raws - {current_raw})
                | (_top_level_extra_material(a) - {current_raw}))
            if normalize_raws:
                a["retired_keys"] = self._canonical_retired_keys([
                    *a.get("retired_keys", []),
                    *(base64.b64encode(raw).decode("ascii")
                      for raw in sorted(normalize_raws))])
            a.pop("key_history", None)
            for name in _TOP_LEVEL_ALT_FIELDS:
                a.pop(name, None)
            # The current key must never also be retired (raw-material
            # comparison, so an alternate encoding of the current key
            # in retired_keys counts too): a retired key that is
            # simultaneously current would let a compromised old key
            # authenticate as the live identity.
            retired_entries = a.get("retired_keys", [])
            if a["public_key"] in retired_entries or (
                    current_raw is not None and current_raw in {
                        raw for k in retired_entries
                        for raw in _recognized_material_raws(k)}):
                raise ValueError(
                    f"relay state: {aid} current key is in retired_keys")
            # Pre-existing takeover must not survive restart/migration:
            # reserved-without-bound-key, or bound id whose current and
            # retired keys lack the passport key, fails closed.
            if aid in self.bound_keys:
                keys = {a["public_key"], *a.get("retired_keys", [])}
                bound_raw = _parse_stored_key_material(self.bound_keys[aid])
                if self.bound_keys[aid] not in keys and (
                        bound_raw is None or bound_raw not in {
                            _parse_stored_key_material(k) for k in keys}):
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
                snap_raw = _parse_stored_key_material(snap)
                if not sender or (snap not in known and (
                        snap_raw is None or snap_raw not in {
                            _parse_stored_key_material(k) for k in known})) \
                        or not verify_envelope(
                        env, snap_raw if snap_raw is not None
                        else base64.b64decode(snap)):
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
        # bound_keys is operator-supplied (passport), never
        # persisted in relay state, but a rotation moves it in
        # memory; roll it back with the rest on save failure so
        # it cannot point at a key the restored agent never had.
        bound_snap = dict(self.bound_keys)
        result = fn()
        try:
            self._save()
        except Exception:
            if getattr(self, "_save_replaced", False):
                self._broken = True
            elif snap is not None:
                self._restore(snap)
                self.bound_keys = bound_snap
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

    @staticmethod
    def _stored_key_bytes(entry):
        """Raw bytes of a stored (current/retired) key in any
        tolerant spelling (any-label PEM, DER/raw
        base64/base64url, hex incl. colon-split, SSH, JWK JSON,
        Latin-1 byte-string), or None if the entry is unparseable
        legacy junk. Callers fall back to an exact string
        comparison when this returns None, so short junk still
        matches itself but never blocks a fresh key; key-like
        unparseable retired entries fail closed in
        rotate_key/_load. Comparison only -- never used to
        accept a key."""
        return _parse_stored_key_material(entry)

    @staticmethod
    def _agent_material(agent):
        """(current_raw, retired_raws, active_declared_raws).

        Retired material from every surface on the record:
        retired_keys, key_history (non-active and active-extra,
        any field), alternate fields naming a different key, and
        recognized material in any other top-level field naming a
        different key. Raises _AgentMaterialError on malformed /
        key-like material (fail closed).
        """
        if not isinstance(agent.get("public_key"), str):
            raise _AgentMaterialError(
                "malformed", "public_key must be a string")
        current_raw = _parse_stored_key_material(
            agent.get("public_key"))
        retired = _agent_retired_material(agent, current_raw)
        _history_retired, active_declared = _history_material(agent)
        return current_raw, retired, active_declared

    def _check_current_not_retired(self, agent):
        """Reject authentication by a retired current key.

        A current key that retired_keys or a non-active
        key_history entry carries (declared or hidden in any
        field), an active history entry naming a different key,
        or malformed/key-like history/alternate material all
        fail closed as unauthorized, before any nonce is burned.
        """
        try:
            current_raw, retired, active_declared = \
                self._agent_material(agent)
        except _AgentMaterialError as exc:
            raise RelayError(
                "unauthorized",
                f"sender key material failed verification: {exc}",
                401) from exc
        if current_raw is None or current_raw in retired or (
                active_declared
                and active_declared != {current_raw}):
            raise RelayError(
                "unauthorized",
                "current key is retired (retired_keys/key_history); "
                "authentication refused", 401)
        return current_raw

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
            # An existing active agent re-registering with its own
            # current key is idempotent, not a claim: exempt it
            # from the reserved/bound checks so a bound agent that
            # rotated A->B is not deadlocked by a bound key still
            # naming A (stale passport / pre-fix state). Proof of
            # possession is still required below, and any other
            # key still hits the checks (and already_registered).
            existing = self.agents.get(agent_id)
            existing_current = bool(
                existing and existing.get("status") == "active"
                and isinstance(pub_b64, str)
                and existing.get("public_key") == pub_b64)
            if not existing_current:
                if agent_id in self.reserved_ids \
                        and agent_id not in self.bound_keys:
                    raise RelayError("forbidden",
                                     "agent_id is reserved", 403)
                if agent_id in self.bound_keys \
                        and pub_b64 != self.bound_keys[agent_id]:
                    raise RelayError(
                        "forbidden",
                        "agent_id is bound to a passport key; "
                        "register with that key", 403)
            # Canonical-id collision: a new id that canonicalizes to an
            # existing (registered, reserved or passport-bound) id
            # would be indistinguishable from it in reputation
            # evidence. Exact re-registration and the exact bound id
            # itself are exempt -- they are the identity in question,
            # even if a lookalike was reserved alongside it.
            if agent_id not in self.agents and agent_id not in self.bound_keys:
                canonical = _canonical_agent_id(agent_id)
                for existing_id in (*self.agents, *self.reserved_ids,
                                    *self.bound_keys):
                    if existing_id != agent_id and \
                            _canonical_agent_id(existing_id) == canonical:
                        raise RelayError(
                            "canonical_id_collision",
                            "agent_id is too similar to an existing agent_id "
                            "(lookalike glyphs are treated as one identity)",
                            409)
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

            if existing_current:
                self._check_current_not_retired(existing)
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
            # A retired key must never become current again (and
            # rotating to the current key is not a rotation): whoever
            # compromised an old key would regain the identity, and
            # sender_public_key snapshots would stop distinguishing
            # eras. Compare raw material, not strings, so alternate
            # encodings (any-label PEM, DER/raw base64/base64url,
            # whitespace/padding variants, hex incl. colon-split,
            # SSH, JWK JSON, Latin-1 byte-string) of the same key
            # are caught too; a short unparseable junk entry still
            # gets an exact string comparison but never blocks a
            # fresh key, while key-like unparseable retired
            # material (percent/backslash/base85/decimal spelling,
            # dense byte-string, long junk) fails closed below:
            # it may be the submitted key in a spelling
            # recognition cannot read.
            # Checked before envelope validation / _rate_check /
            # _consume, so a rejected rotation burns no replay nonce
            # (_validate_envelope itself registers nothing; only
            # _consume in apply() does).
            # Normalize first: bare string -> [string], tuple -> list.
            # A non-string entry (dict/list/int wrapping a retired
            # key) refuses the rotation here, before any nonce is
            # consumed, rather than comparing unequal and letting
            # the retired key back in.
            retired = self._normalized_retired_keys(
                agent.get("retired_keys", []))
            if retired is None:
                raise RelayError("internal_error",
                                 "agent retired_keys corrupt; rotation refused", 500)
            for label, entry in (("current", agent.get("public_key")),
                                 *(("retired", e) for e in retired)):
                stored = self._stored_key_bytes(entry)
                if (stored is not None and stored == new_pub) \
                        or entry == new_pub_b64:
                    raise RelayError(
                        "key_reuse",
                        f"new_public_key is the {label} key; "
                        "rotate to a fresh key (retired keys cannot be re-activated)",
                        409)
            if any(_is_key_like_unparseable(entry) for entry in retired):
                raise RelayError(
                    "key_reuse",
                    "agent retired_keys contain key-like unparseable "
                    "retired material; rotation refused (fail closed, "
                    "retired keys cannot be re-activated)",
                    409)
            # key_history / alternate fields / extra top-level
            # fields are checked too, before any nonce is burned:
            # a new key hidden in any of them (declared decoy plus
            # comment/thumbprint/key_id material, an x/
            # public_key_pem alternate, a top-level comment) is
            # retired re-use, malformed shapes refuse as corrupt,
            # key-like unreadable material fails closed, and a
            # current key that is itself retired in history
            # cannot sign a rotation back to life.
            try:
                current_raw, retired_raws, active_declared = \
                    self._agent_material(agent)
            except _AgentMaterialError as exc:
                if exc.kind == "key_like":
                    raise RelayError(
                        "key_reuse",
                        f"{exc}; rotation refused (fail closed)",
                        409) from exc
                raise RelayError(
                    "internal_error",
                    f"agent key material corrupt ({exc}); "
                    "rotation refused", 500) from exc
            if current_raw is None or (
                    active_declared
                    and active_declared != {current_raw}):
                raise RelayError(
                    "internal_error",
                    "agent key material corrupt (active "
                    "key_history does not match public_key); "
                    "rotation refused", 500)
            if new_pub in retired_raws:
                raise RelayError(
                    "key_reuse",
                    "new_public_key is retired key material "
                    "(retired_keys/key_history/alternate field); "
                    "rotate to a fresh key", 409)
            if current_raw in retired_raws:
                raise RelayError(
                    "unauthorized",
                    "current key is retired (retired_keys/"
                    "key_history); rotation refused", 401)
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
                # retired is the normalized list-of-strings copy, so
                # this is safe even when the stored shape was a bare
                # string or tuple; store it back with every parseable
                # entry (the outgoing current key included) in
                # canonical standard base64, junk preserved verbatim.
                agent["retired_keys"] = self._canonical_retired_keys([
                    *retired, agent["public_key"],
                    *(base64.b64encode(raw).decode("ascii")
                      for raw in sorted(retired_raws))])
                agent.pop("key_history", None)
                for name in _TOP_LEVEL_ALT_FIELDS:
                    agent.pop(name, None)
                agent["public_key"] = new_pub_b64
                # A passport-bound agent's bound key follows the
                # rotation; otherwise re-registering with the new
                # key is refused for not matching the retired
                # bound key, and the retired key is refused
                # everywhere else -- a deadlock. Only ids already
                # bound are updated.
                if agent_id in self.bound_keys:
                    self.bound_keys[agent_id] = new_pub_b64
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
            # Send auth: a sender whose current key is retired
            # in retired_keys/key_history (any field) cannot
            # authenticate with it, before signature/nonce checks.
            self._check_current_not_retired(sender)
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
        self._check_current_not_retired(agent)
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
