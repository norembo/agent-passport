#!/usr/bin/env python3
"""VELORA Agent Passport + reputacija. Be išorinių priklausomybių.

Pasas = agento tapatybė. Ledger = append-only, hash-chain žurnalas
patikrintų užduočių rezultatų. Reputacija skaičiuojama tik iš ledger
įrašų — pažadai ir savęs vertinimas balų neduoda.
"""
import base64, hashlib, json, math, re, unicodedata, uuid
from datetime import datetime, timezone
from functools import lru_cache

PASSPORT_VERSION = "1.0"
TRUST_LEVELS = ("unverified", "verified", "trusted")
# Kiek sveria tikrintojo balsas pagal jo trust level (anti-gaming:
# naujas/nepatikrintas agentas beveik negali „prikelti" kito reputacijos).
VERIFIER_WEIGHT = {"unverified": 0.25, "verified": 0.6, "trusted": 1.0}
OUTCOMES = ("verified", "failed", "verification_rejected")
HALF_LIFE_DAYS = 180.0
GENESIS_PREV_HASH = "0" * 64
# Same grammar as join (server/rest.py) and relay (server/relay.py):
# suffix 2-41 chars, first char alphanumeric. Rejects agent.x,
# separator-led (agent.-foo) and overlong ids that the old
# agent\.[a-z0-9_-]+ grammar let through. Existing ids such as
# agent.myliupalanga fit.
AGENT_ID_RE = re.compile(r"agent\.[a-z0-9][a-z0-9_-]{1,40}")


def _valid_agent_id(agent_id):
    return isinstance(agent_id, str) and bool(
        AGENT_ID_RE.fullmatch(agent_id))


# Canonical task_id grammar, shared with sdk/python/vap.py and
# validator/go/main.go (fixtures/task_id_vectors.json pins all three):
# a string of 1-128 chars, ASCII alphanumeric first/last, interior
# [A-Za-z0-9._:-]. Without it, append_outcome accepted None/123/""/list
# and dedup equality made 1 == True == 1.0 the same task while "1"
# was a different one. Legacy entries already in a ledger are NOT
# re-validated on load (verify_chain untouched), so history cannot
# break; only new appends are checked.
TASK_ID_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?")


def _valid_task_id(task_id):
    return isinstance(task_id, str) and bool(
        TASK_ID_RE.fullmatch(task_id))


# Canonical identity form for self-verdict comparison, matching
# server/layers.py _canonical_id (confusables included) and the
# ASCII fold in server/relay.py / sdk/python/vap.py: NFKD, combining
# marks and format/control chars dropped, Cyrillic/Greek/etc.
# confusables folded to ASCII, case folded, non-alphanumerics
# stripped, homoglyph classes 1/l/i, 0/o, 5/s, 8/b folded to the
# digit. New ids are ASCII-only (AGENT_ID_RE), but legacy ledger
# entries may carry Unicode lookalikes, so reputation counting
# compares worker/verifier canonically: agent.foo verified by
# agent.f0o / agent.f-oo / agent.fоо (Cyrillic о) is a self-verdict
# and must neither be appended nor counted. Conservative merging
# can only merge identities, never split one party into many.
_CANONICAL_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "п": "n", "э": "e", "є": "e",
    "ӏ": "l", "Ӏ": "l",
    "ο": "o", "α": "a", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "κ": "k",
    "ν": "v", "ε": "e", "μ": "u", "β": "b", "ω": "w", "η": "n", "ι": "i",
    "ϲ": "c", "Ϲ": "c", "ς": "c", "σ": "c",
    "օ": "o", "ո": "n", "ս": "u", "հ": "h", "ց": "g",
    "Ꭺ": "a", "ꭺ": "a",
    "ɑ": "a", "ɐ": "a", "ə": "e", "ɡ": "g", "ı": "i", "ł": "l", "ø": "o",
    "đ": "d", "æ": "ae", "œ": "oe", "ð": "d", "þ": "th", "ſ": "s",
    "ƒ": "f", "ɨ": "i", "ʉ": "u", "ʌ": "v",
    "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g", "ʜ": "h",
    "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o",
    "ᴘ": "p", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w",
    "ʏ": "y", "ᴢ": "z",
}
_CANONICAL_HOMOGLYPH = {"l": "1", "i": "1", "o": "0", "s": "5", "b": "8"}


def _canonical_agent_id(value):
    """Canonical identity form, or None if not a usable id string."""
    if not isinstance(value, str) or len(value) > 256:
        return None
    out = []
    for ch in unicodedata.normalize("NFKD", value):
        if unicodedata.category(ch) in ("Mn", "Me", "Cf", "Cc"):
            continue
        ch = _CANONICAL_CONFUSABLES.get(ch, ch)
        for folded in ch.casefold():
            for c in _CANONICAL_CONFUSABLES.get(folded, folded):
                c = _CANONICAL_HOMOGLYPH.get(c, c)
                if c.isalnum():
                    out.append(c)
    return "".join(out) or None


def _is_self_verdict(worker, verifier):
    """True if worker/verifier are one identity, lookalikes included.

    Exact equality covers degenerate legacy ids with no canonical
    form; otherwise the canonical forms must both exist and match.
    A missing/non-string verifier is not a self-verdict (legacy
    entries without a verifier keep their old counting)."""
    if worker is not None and worker == verifier:
        return True
    worker_canon = _canonical_agent_id(worker)
    return (worker_canon is not None
            and worker_canon == _canonical_agent_id(verifier))


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj):
    """Kanoninis JSON hash'ui: raktai surikiuoti, be tarpų, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


# ------------------------------------------------- Ed25519 viešasis raktas
# Kanoninis grynai stdlib parseris (be cryptography priklausomybės).
# Priima tą patį raktą visomis įprastomis koduotėmis ir grąžina 32 raw
# baitus, kad palyginimas visada vyktų pagal medžiagą, ne pagal tekstą:
#   * PEM SubjectPublicKeyInfo (-----BEGIN PUBLIC KEY-----)
#   * DER SubjectPublicKeyInfo, base64 arba base64url (44 baitai)
#   * raw 32 baitai, base64 arba base64url
# Bare base64 padding neprivalomas, bet jei yra — turi būti tikslus.
# Atmetama: ne-string, private-key PEM, kito algoritmo DER, mišri
# base64/base64url abėcėlė, blogas padding, nekanoniniai trailing bitai,
# vidiniai tarpai bare koduotėje, trailing junk ir bet koks kitas ilgis.
# Taip pat atmetami y in {0, 1, p-1} taškai abiem x-sign bito
# reikšmėmis (sign bitas — vyriausias paskutinio baito bitas;
# y=0/1 su sign=1 yra zero/identity sign-variantai, y=p-1 —
# small-order) bei nekanoniniai y >= p (p = 2^255-19). Be to,
# kaip relay validate_public_key, taškas privalo būti ant kreivės
# (x=0 su sign=1 nekanoninis) ir prime-order: [8]P != identity ir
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
    """Strict base64/base64url decode; padding optional but exact if given.

    Rejects mixed alphabets, bad/excess padding and non-canonical
    trailing bits (re-encoding must reproduce the input core exactly).
    """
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
    wrong-algorithm DER and trailing junk. See the section comment
    above for the accepted encodings.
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
        # No PEM headers, blank lines or spaces inside the body.
        if any(not line or line != line.strip(" \t") or ":" in line
               for line in body_lines):
            raise ValueError("invalid Ed25519 public key PEM")
        body = "".join(body_lines)
        der = _decode_b64_strict(body, standard_only=True)
        # PEM body must carry canonical padding, unlike bare base64.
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
    """Raw bytes if key parses as Ed25519, else None (never raises)."""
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


# ------------------------------------------------- known key material
# A passport may carry retired material outside key_history: the
# top-level retired_keys field written by the VAP Registry export
# (sdk/python/vap.py), and dict entries there, in key_history or in
# the current public_key entry may carry the key under any of
# key/public_key/publicKey/pem/x (JWK-ish). All of it is known
# material, recognized tolerantly (see above): validation and
# rotation must see every field and spelling, or a retired/revoked
# key hidden in an alternate field or spelling could be rotated
# back in. Recognized material in ANY other field of a retired/
# non-active entry dict (comment/thumbprint/key_id/
# public_key_pem/nested metadata) or at top level counts too,
# even beside a decoy parseable declared key: entry/top-level
# scans (_recognized_material_raws) count it retired/known, and
# alternate-current fields (publicKey/pem/x/public_key_pem/...)
# must agree with the declared current key. Entry shapes mirror vap Registry._history_entry_key /
# _history_entries: retired_keys is a list of string/dict entries, a
# bare string, or a single dict entry; anything else (set, tuple,
# nested containers, dict of entries, non-string key values other
# than a JWK-ish dict) is malformed and fails closed instead of
# being ignored. An entry whose material fields disagree
# (different text and not the same raw material in another
# spelling) is ambiguous and likewise a validation error. Short
# unparseable legacy junk counts as no Ed25519 material and does
# not block rotating away; long key-like unparseable material in a
# retired/non-active entry fails closed (validation error and
# rotation blocked), because it may be a retired key spelled in a
# way recognition cannot read.
def _entry_key_material(label, entry):
    """(raws, values, errors, declared_raws) for a dict entry.

    Declared fields are key/public_key/publicKey/pem/x; values are
    the usable (non-empty) declared values (a JWK-ish dict value
    displays as its x/key text) and declared_raws the tolerantly
    recognized Ed25519 raw bytes among them, whatever the
    algorithm label or spelling. raws additionally includes every
    recognized key anywhere else in the entry dict -- comment,
    thumbprint, key_id, public_key_pem, nested metadata, any
    field -- so a retired key hidden beside a decoy declared key
    still counts as that entry's material. Error messages
    deliberately do not use the "key_history[<id>]:" prefix that
    rotate_passport_key tolerates for pre-existing malformed/
    mislabeled entries: alternate-field ambiguity and malformed
    shapes always block rotation.
    """
    pairs, errors = [], []
    for name in _KEY_MATERIAL_FIELDS:
        if name not in entry:
            continue
        value = entry[name]
        if value is None or value == "":
            continue
        display, raw, shape_ok = _material_field_display(
            value, allow_bytes=False)
        if not shape_ok:
            errors.append(f"{label} {name} turi būti string")
            continue
        pairs.append((display, raw))
    if not pairs and not errors:
        errors.append(f"{label} turi turėti key arba public_key "
                      "(arba publicKey/pem/x)")
    if _material_conflicts(pairs):
        errors.append(
            f"{label} key/public_key conflict: "
            "key material fields nesutampa")
    declared_raws = {raw for _display, raw in pairs
                     if raw is not None}
    raws = declared_raws | _recognized_material_raws(entry)
    values = [display for display, _raw in pairs]
    return raws, values, errors, declared_raws


def _top_level_alternate_material(p):
    """(raws, values, errors) for alternate top-level fields.

    Alternate current material (publicKey/pem/x/public_key_pem/...)
    beside the public_key entry counts as known material under
    the same conflict rules; it is not an issuance field (the
    strict public_key.key still decides what the current key is).
    Recognized material nested anywhere inside an alternate value
    counts too, and naming more than one key conflicts.
    """
    pairs, errors = [], []
    scanned = set()
    for name in _TOP_LEVEL_ALT_FIELDS:
        if name not in p:
            continue
        value = p[name]
        if value is None or value == "":
            continue
        display, raw, shape_ok = _material_field_display(
            value, allow_bytes=False)
        if not shape_ok:
            errors.append(f"{name} turi būti string")
            continue
        pairs.append((display, raw))
        scanned |= _recognized_material_raws(value)
    if _material_conflicts(pairs) or len(scanned) > 1:
        errors.append("publicKey/pem/x conflict: "
                      "key material fields nesutampa")
    raws = {raw for _display, raw in pairs if raw is not None}
    return raws | scanned, [display for display, _raw in pairs], errors


def _retired_key_material(p):
    """(raws, errors) for top-level retired_keys, vap container shapes."""
    if "retired_keys" not in p or p["retired_keys"] is None:
        return set(), []
    value = p["retired_keys"]
    if isinstance(value, list):
        entries = value
    elif isinstance(value, (str, dict)):
        entries = [value]
    else:
        return set(), ["retired_keys turi būti sąrašas, string "
                       "arba objektas"]
    raws, errors = set(), []
    for entry in entries:
        if isinstance(entry, str):
            if not entry.strip():
                errors.append("retired_keys įrašas negali būti tuščias")
                continue
            entry_raws = _recognized_material_raws(entry)
            if entry_raws:
                raws |= entry_raws
            elif _is_key_like_unparseable(entry):
                errors.append(
                    "retired_keys: key-like unparseable retired "
                    "material (fail closed)")
        elif isinstance(entry, dict):
            if "algorithm" in entry and (
                    not isinstance(entry["algorithm"], str)
                    or not entry["algorithm"].strip()):
                errors.append(
                    "retired_keys algorithm turi būti string")
            if entry.get("status") is not None and not isinstance(
                    entry["status"], str):
                errors.append("retired_keys status turi būti string")
            entry_raws, entry_values, entry_errors, declared_raws = \
                _entry_key_material("retired_keys", entry)
            raws |= entry_raws
            errors += entry_errors
            # Key-like declared material fails closed even when a
            # hidden field elsewhere in the entry parses: the
            # unreadable declared spelling may be another retired
            # key in disguise.
            if not declared_raws and (
                    _is_key_like_unparseable(entry) or any(
                        _is_key_like_unparseable(value)
                        for value in entry_values)):
                errors.append(
                    "retired_keys: key-like unparseable retired "
                    "material (fail closed)")
        else:
            errors.append(
                "retired_keys įrašai turi būti string arba objektai")
    return raws, errors


# ---------------------------------------------------------------- pasas
def create_passport(agent_id, name, provider, capabilities,
                    protocol_versions=("1.0",), framework=None, model=None,
                    public_key=None, key_algorithm="none",
                    trust_level="unverified", status="active",
                    created_at=None, endpoints=None):
    passport = {
        "passport_version": PASSPORT_VERSION,
        "agent_id": agent_id,
        "name": name,
        "provider": provider,
        # Modelis/framework — informaciniai laukai; protokolas nuo jų
        # nepriklauso, agentas gali juos keisti neprarasdamas reputacijos.
        "implementation": {"framework": framework, "model": model},
        "capabilities": list(capabilities),
        "protocol_versions": list(protocol_versions),
        "public_key": {"algorithm": key_algorithm, "key": public_key},
        "created_at": created_at or _now(),
        "trust_level": trust_level,
        "status": status,
        "endpoints": endpoints or [],
    }
    errors = validate_passport(passport)
    if errors:
        raise ValueError("; ".join(errors))
    return passport


def validate_passport(p):
    errors = []
    if not isinstance(p, dict):
        return ["pasas turi būti JSON objektas"]
    if p.get("passport_version") != PASSPORT_VERSION:
        errors.append("passport_version turi būti 1.0")
    if not _valid_agent_id(p.get("agent_id")):
        errors.append("agent_id formatas: agent.<vardas>")
    for f in ("name", "provider", "created_at"):
        if not p.get(f):
            errors.append(f"trūksta {f}")
    if not isinstance(p.get("capabilities"), list):
        errors.append("capabilities turi būti sąrašas")
    pv = p.get("protocol_versions")
    if not isinstance(pv, list) or not pv:
        errors.append("protocol_versions turi būti netuščias sąrašas")
    pk = p.get("public_key") or {}
    if not isinstance(pk, dict):
        errors.append("public_key turi būti objektas")
        pk = {}
    if pk.get("algorithm") not in ("none", "hmac-sha256", "ed25519"):
        errors.append("public_key.algorithm: none|hmac-sha256|ed25519")
    if pk.get("algorithm") not in (None, "none") and not pk.get("key"):
        errors.append("public_key.key privalomas, kai algorithm != none")
    # Ed25519 raktas privalo parse'intis bet kuria priimama koduote;
    # "not-a-key" tipo šiukšlė nebėra galiojantis pasas.
    public_raw = None
    if pk.get("algorithm") == "ed25519" and pk.get("key"):
        public_raw = _try_parse_ed25519(pk["key"])
        if public_raw is None:
            errors.append("public_key.key: netinkamas Ed25519 viešasis raktas")
    # Material identity ignores the algorithm label, the field name
    # and the spelling: a key recognized tolerantly under
    # public_key.key or an alternate public_key/publicKey/pem/x
    # field is current material, and fields disagreeing is ambiguous
    # (validation error). The strict public_raw above still decides
    # whether the current key itself is issuable.
    if pk:
        public_raws, pk_values, pk_errors, public_declared_raws = \
            _entry_key_material("public_key", pk)
    elif isinstance(p.get("public_key"), str) and p["public_key"]:
        pk_values = [p["public_key"]]
        public_raws = _recognized_material_raws(pk_values[0])
        public_declared_raws = set(public_raws)
        pk_errors = []
    else:
        public_raws, pk_values, pk_errors = set(), [], []
        public_declared_raws = set()
    # _entry_key_material also flags a missing key; that case is
    # already covered by the algorithm checks above (algorithm
    # "none" legitimately has no key), so keep only shape/conflict
    # errors here.
    errors += [e for e in pk_errors
               if "turi turėti key arba public_key" not in e]
    # Top-level publicKey/pem/x alternate current material: same
    # conflict rules against the public_key entry.
    alt_raws, alt_values, alt_errors = _top_level_alternate_material(p)
    errors += alt_errors
    if alt_values and pk_values and _material_conflicts(
            [(value, _try_parse_ed25519_tolerant(value))
             for value in pk_values + alt_values]):
        errors.append("publicKey/pem/x conflict: alternate current "
                      "material nesutampa su public_key")
    elif alt_raws and public_declared_raws \
            and alt_raws != public_declared_raws:
        errors.append("publicKey/pem/x conflict: alternate current "
                      "material nesutampa su public_key")
    # algorithm "none" must carry no key material at all -- not in
    # public_key.key, not in an alternate top-level field, not
    # hidden in another field of the public_key entry. Likewise a
    # hmac-sha256 label over recognized Ed25519 material is a
    # mislabel, exactly as in key_history.
    if pk.get("algorithm") == "none" and (
            pk_values or alt_values or public_raws or alt_raws):
        errors.append(
            "public_key.algorithm none negali turėti key material "
            "(algorithm none with key material)")
    elif pk.get("algorithm") == "hmac-sha256" and (
            public_raws or alt_raws):
        errors.append(
            "public_key: algorithm hmac-sha256 neatitinka "
            "Ed25519 rakto medžiagos")
    public_raws |= alt_raws
    if p.get("trust_level") not in TRUST_LEVELS:
        errors.append(f"trust_level turi būti vienas iš {TRUST_LEVELS}")
    if p.get("status") not in ("active", "pending", "suspended"):
        errors.append("status: active|pending|suspended")
    history = p.get("key_history", [])
    active_raws = set()
    active_declared_raws = set()
    non_active_raws = set()
    if not isinstance(history, list):
        errors.append("key_history turi būti sąrašas")
    else:
        active = [k for k in history if isinstance(k, dict) and k.get("status") == "active"]
        seen_raw = {}
        for key in history:
            if not isinstance(key, dict) or not key.get("key_id"):
                errors.append(
                    "key_history įrašas turi turėti key_id ir "
                    "key arba public_key")
                continue
            key_id = key["key_id"]
            # Unhashable/non-string key_id is a validation error, never
            # a TypeError from set/dict bookkeeping below.
            display_id = key_id if isinstance(key_id, str) else repr(key_id)
            if not isinstance(key_id, str):
                errors.append("key_history key_id turi būti string")
            if key.get("status") not in ("active", "rotated", "revoked"):
                errors.append("key_history status: active|rotated|revoked")
            # Every material field (key/public_key/publicKey/pem/x)
            # carries material, recognized in any spelling; fields
            # disagreeing is ambiguous and an error (see
            # _entry_key_material), so a revoked entry cannot hide a
            # second key beside a decoy.
            entry_raws, entry_values, entry_errors, declared_raws = \
                _entry_key_material(f"key_history[{display_id}]", key)
            if key.get("status") == "active":
                active_raws |= entry_raws
                active_declared_raws |= declared_raws
            else:
                # Every recognized key in a non-active entry --
                # declared decoy and hidden comment/thumbprint/
                # key_id material alike -- is retired material.
                non_active_raws |= entry_raws
            errors += entry_errors
            # Key-like unparseable material in a non-active
            # (retired/rotated/revoked) entry fails closed: it may
            # be a retired key in an unreadable spelling. Short
            # legacy junk and the active entry (recovery path) are
            # exempt here; an active ed25519 entry that does not
            # parse is flagged by the algorithm check below.
            if key.get("status") != "active" and not declared_raws and (
                    _is_key_like_unparseable(key) or any(
                        _is_key_like_unparseable(value)
                        for value in entry_values)):
                errors.append(
                    f"key_history[{display_id}]: key-like "
                    "unparseable retired material (fail closed)")
            # Trūkstamas algorithm istorijoje = ed25519 (rotacijos įrašai).
            # Parse'iname nepriklausomai nuo algorithm žymės: įrašas,
            # kuris parse'inasi kaip Ed25519 (PEM/DER/raw), yra Ed25519
            # medžiaga ir su hmac-sha256/none žyme — relabel'inimas
            # nepaslepia rakto nuo duplicate/reuse patikrų. Legacy HMAC
            # paslaptis, kuri yra kanoninė 44 simbolių base64 eilutė,
            # todėl irgi skaičiuojama kaip Ed25519 medžiaga
            # (fail-closed); neparse'inama HMAC istorija lieka legali.
            algorithm = key.get("algorithm", "ed25519")
            if algorithm not in ("ed25519", "hmac-sha256", "none"):
                errors.append("key_history algorithm: ed25519|hmac-sha256|none")
            elif algorithm == "ed25519" and not declared_raws \
                    and not entry_errors:
                errors.append(
                    f"key_history[{display_id}]: "
                    "netinkamas Ed25519 viešasis raktas")
            elif algorithm in ("hmac-sha256", "none") and entry_raws:
                errors.append(
                    f"key_history[{display_id}]: algorithm {algorithm} "
                    "neatitinka Ed25519 rakto medžiagos")
            for raw in entry_raws:
                if raw in seen_raw:
                    # Ta pati medžiaga kita koduote, kita žyme ar kitame
                    # lauke vis tiek dublikatas: rotated/revoked raktas
                    # negali grįžti kaip "kitas".
                    errors.append(
                        "key_history: dubliuojama Ed25519 rakto medžiaga "
                        f"({seen_raw[raw]}, {display_id})")
                else:
                    seen_raw[raw] = display_id
        # Duplicate check by equality, not hashing: unhashable key_id
        # values must not raise here.
        seen_ids = []
        duplicate_ids = False
        for k in history:
            if not isinstance(k, dict):
                continue
            if k.get("key_id") in seen_ids:
                duplicate_ids = True
            else:
                seen_ids.append(k.get("key_id"))
        if duplicate_ids:
            errors.append("key_history key_id turi būti unikalūs")
        if len(active) > 1 or (pk.get("algorithm") != "none" and history
                                and len(active) != 1):
            errors.append("key_history turi turėti tik vieną active raktą")
        if len(active) == 1:
            # Active algorithm privalo sutapti su public_key algorithm,
            # o pats raktas — su public_key: Ed25519 lyginamas pagal
            # raw baitus, ne tekstą (PEM ir raw-base64 yra tas pats
            # raktas); legacy hmac lyginamas tiksliai.
            active_algorithm = active[0].get("algorithm", "ed25519")
            _all_active_raws, active_values, _active_errors, \
                active_entry_declared = _entry_key_material(
                    "key_history active", active[0])
            if active_algorithm != pk.get("algorithm"):
                errors.append(
                    "public_key turi sutapti su active key_history raktu "
                    "(algorithm neatitinka)")
            elif active_algorithm == "ed25519":
                if (public_declared_raws and active_entry_declared
                        and not public_declared_raws
                        & active_entry_declared) or (
                        public_raw is not None
                        and active_entry_declared
                        and public_raw not in active_entry_declared):
                    errors.append(
                        "public_key turi sutapti su active key_history raktu")
            elif pk.get("key") not in active_values:
                errors.append(
                    "public_key turi sutapti su active key_history raktu")
    # Top-level retired_keys (VAP Registry export shape) is known
    # retired material: malformed containers fail closed, and the
    # current/active key appearing there is re-activation of a
    # retired key. Retired material that only duplicates a
    # rotated/revoked history entry is the normal post-rotation
    # state and is not an error.
    retired_raws, retired_errors = _retired_key_material(p)
    errors += retired_errors
    # The declared current/alternate/active key must not be
    # retired or non-active history material, in any field or
    # spelling: a top-level x (or public_key_pem, or public_key
    # itself) naming a revoked key is re-activation, even when
    # public_key names a different, fresh key beside it. Extra
    # material merely mentioned in a comment/thumbprint field is
    # known/retired evidence, not a current claim, so it is the
    # declared claims that are checked here.
    current_claim_raws = (public_declared_raws | alt_raws
                          | active_declared_raws)
    if retired_raws & current_claim_raws:
        errors.append(
            "retired_keys: dabartinis raktas negali būti retired "
            "(historical key material must not be re-used)")
    if non_active_raws & current_claim_raws:
        errors.append(
            "key_history: dabartinis/alternate raktas negali būti "
            "rotated/revoked (historical key material must not "
            "be re-used)")
    return errors

def promoted_trust_level(entries, agent_id, passports=None, now=None):
    """Calculate trust promotion from verified work, never from self-claims.

    Verified: 3 verified tasks, score >= 65, confidence >= .4, two verifiers.
    Trusted: 10 verified tasks, score >= 80, confidence >= .7, three verifiers.
    """
    passports = passports or {}
    rep = reputation(entries, agent_id, passports, now=now)
    # Canonical self-verdicts (lookalike verifier) never count, and
    # lookalike verifier ids are one verifier, not several.
    verified = [e for e in entries if e.get("type") == "task_outcome"
                and e.get("worker") == agent_id
                and e.get("outcome") == "verified"
                and not _is_self_verdict(e.get("worker"),
                                         e.get("verifier"))]
    verifiers = {_canonical_agent_id(e.get("verifier"))
                 or e.get("verifier")
                 for e in verified if e.get("verifier")}
    if len(verified) >= 10 and len(verifiers) >= 3 and rep["score"] >= 80 and rep["confidence"] >= .7:
        return "trusted"
    if len(verified) >= 3 and len(verifiers) >= 2 and rep["score"] >= 65 and rep["confidence"] >= .4:
        return "verified"
    return "unverified"


def rotate_passport_key(passport, key_id, public_key, created_at=None):
    """Rotate the passport key while retaining old keys for audit verification.

    The new key is parsed BEFORE any mutation and must be a real
    Ed25519 public key in an accepted encoding (PEM SPKI, DER SPKI
    base64/base64url, or raw base64/base64url); malformed keys are
    rejected, so a rotation can never lock the agent out with junk.
    Re-use is checked by raw key bytes against the current key and
    every history entry (active, rotated or revoked) in ANY encoding
    and under ANY algorithm label: a history key that parses as
    Ed25519 counts as Ed25519 material even if relabeled
    hmac-sha256/none, so rotating away from a compromised key and
    back — even re-encoded or relabeled — would defeat rotation.
    Known material also includes top-level retired_keys in any vap
    container shape (list/string/dict entries), every material field
    (key/public_key/publicKey/pem/x) of every history/retired/current
    entry, top-level publicKey/pem/x alternate current material, and
    every tolerant spelling of the material (hex/0x/DER-hex,
    split/excess-padded/pad-bit-flipped base64, any-label PEM with
    headers, SSH authorized_keys form, JWK-ish), so a retired key
    hidden in an alternate field or spelling is still retired.
    Ambiguous entries (material fields disagreeing), malformed
    retired/history containers and long key-like unparseable
    retired/non-active material fail closed: rotation raises before
    any mutation instead of ignoring the hidden material.
    (Fail-closed corollary: a legacy HMAC secret that happens to be
    canonical 44-char base64 parses as raw Ed25519 and counts too;
    a short non-parseable HMAC history entry does not block rotating
    away to a fresh Ed25519 key, a long key-like one does.) The new
    key is stored in the one canonical encoding (PEM SPKI) in both
    public_key and key_history; top-level alternate fields naming
    the outgoing key are dropped, since the outgoing key is then
    represented in key_history.

    Recovery path: if the current/history key material is unparseable
    (e.g. written before strict validation), rotation to a valid new
    key is still allowed provided the new raw bytes differ from every
    *parseable* historical key; the malformed entries stay in history
    for audit and validate_passport keeps flagging them. Pre-existing
    algorithm-mislabeled entries are tolerated the same way when
    rotating away to a fresh key. Any other validation error (e.g.
    an unhashable key_id) still blocks the rotation with ValueError.
    Works on a copy and only commits after validation, so a rejected
    rotation never leaves the passport half-mutated.
    """
    if not isinstance(passport, dict):
        raise ValueError("passport must be an object")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id and public_key are required")
    # Parse first: malformed/non-string new keys never touch the passport.
    new_raw = parse_ed25519_public_key(public_key)
    canonical_key = canonical_ed25519_public_key(public_key)
    import copy
    updated = copy.deepcopy(passport)
    history = updated.get("key_history", [])
    if not isinstance(history, list):
        raise ValueError("key_history turi būti sąrašas")
    history = list(history)
    if any(k.get("key_id") == key_id for k in history if isinstance(k, dict)):
        raise ValueError("key_id already exists in key_history")
    current = updated.get("public_key") or {}
    # Current material from either field name, or a bare-string
    # public_key; any other container shape is malformed and fails
    # closed rather than hiding material from the re-use check.
    if isinstance(current, dict):
        current_raws, current_values, current_errors, \
            current_declared_raws = _entry_key_material(
                "public_key", current) if current \
            else (set(), [], [], set())
        blocking = [e for e in current_errors
                    if "turi turėti key arba public_key" not in e]
        if blocking:
            raise ValueError("; ".join(blocking))
    elif isinstance(current, str):
        current_values = [current]
        current_raws = _recognized_material_raws(current)
        current_declared_raws = set(current_raws)
        current = {"algorithm": "ed25519", "key": current}
    else:
        raise ValueError("public_key turi būti objektas")
    # Top-level publicKey/pem/x alternate current material counts
    # under the same conflict rules; disagreeing alternate material
    # fails closed, agreeing material is outgoing material too.
    alt_raws, alt_values, alt_errors = \
        _top_level_alternate_material(updated)
    if alt_errors:
        raise ValueError("; ".join(alt_errors))
    if alt_values and current_values and _material_conflicts(
            [(value, _try_parse_ed25519_tolerant(value))
             for value in current_values + alt_values]):
        raise ValueError("publicKey/pem/x conflict: alternate current "
                         "material nesutampa su public_key")
    if alt_raws and current_declared_raws \
            and alt_raws != current_declared_raws:
        raise ValueError("publicKey/pem/x conflict: alternate current "
                         "material nesutampa su public_key")
    current_key_text = (current_values[0] if current_values
                        else alt_values[0] if alt_values else None)
    current_raw = (_try_parse_ed25519_tolerant(current_key_text)
                   if current_key_text else None)
    # Known material by raw bytes, regardless of algorithm label,
    # field name or spelling: anything recognized tolerantly as
    # Ed25519 counts, including top-level retired_keys and
    # alternate fields. Only string key_ids go into the tolerated
    # set — an unhashable key_id must surface as a validation
    # ValueError below, not a TypeError here.
    retired_raws, retired_errors = _retired_key_material(updated)
    if retired_errors:
        raise ValueError("; ".join(retired_errors))
    # Recognized material in any other top-level field (comment,
    # thumbprint, key_id, nested metadata, an extra field of the
    # public_key entry) is known material too: rotating to it is
    # re-use, whatever field name carried it.
    known_raw = (set(current_raws) | alt_raws | retired_raws
                 | _top_level_extra_material(updated))
    tolerated_history_ids = set()
    active_entry_values = []
    for entry in history:
        if isinstance(entry, str):
            # Bare-string history entry: material still counts (the
            # final validation rejects the shape itself).
            known_raw |= _recognized_material_raws(entry)
            continue
        if not isinstance(entry, dict):
            continue
        entry_id = entry.get("key_id")
        display_id = entry_id if isinstance(entry_id, str) \
            else repr(entry_id)
        entry_raws, entry_values, entry_errors, declared_raws = \
            _entry_key_material(f"key_history[{display_id}]", entry)
        known_raw |= entry_raws
        if entry_errors:
            # Ambiguous/malformed alternate fields fail closed; only
            # unparseable-string or mislabeled material (no entry
            # errors) gets the recovery tolerance below.
            raise ValueError("; ".join(entry_errors))
        key_like_entry = not declared_raws and (
            _is_key_like_unparseable(entry) or any(
                _is_key_like_unparseable(value)
                for value in entry_values))
        mirrors_current = (
            entry.get("status") == "active" and entry_values
            and all(value in current_values + alt_values
                    for value in entry_values))
        if key_like_entry and not mirrors_current:
            # Key-like unparseable retired material fails closed
            # for every target. The one recovery exception is an
            # active entry that merely mirrors the current key
            # text: rotating away from it is allowed once, after
            # which validate_passport flags it as retired key-like
            # material and further rotation is blocked.
            raise ValueError(
                f"key_history[{display_id}]: key-like "
                "unparseable retired material (fail closed)")
        if entry.get("status") == "active":
            active_entry_values += entry_values
        algorithm = entry.get("algorithm", "ed25519")
        if isinstance(entry_id, str) and (
                (algorithm == "ed25519" and not declared_raws)
                or (algorithm in ("hmac-sha256", "none")
                    and entry_raws)
                or (key_like_entry and mirrors_current)):
            # Pre-existing malformed/mislabeled entry: tolerated when
            # rotating away, still flagged by validate_passport.
            tolerated_history_ids.add(entry_id)
    # A key-like unparseable current/alternate claim that does not
    # mirror the active history entry is unknown extra material,
    # not the recovery case: fail closed. (When it is the sole
    # current claim, rotating away is the recovery path.)
    key_like_current = [value for value in current_values + alt_values
                        if _is_key_like_unparseable(value)]
    if key_like_current and active_entry_values and not all(
            value in active_entry_values
            for value in key_like_current):
        raise ValueError(
            "public_key: key-like unparseable current material "
            "inconsistent with active key_history (fail closed)")
    if new_raw in known_raw:
        raise ValueError("historical key material must not be re-used")
    if current_key_text:
        # Represent the outgoing key in history unless already there
        # (by raw bytes when parseable, else by exact text, in
        # either field).
        def _represented(entry):
            if isinstance(entry, str):
                return entry == current_key_text or (
                    current_raw is not None
                    and _try_parse_ed25519_tolerant(entry) == current_raw)
            if not isinstance(entry, dict):
                return False
            entry_raws, entry_values, _errors, _declared = \
                _entry_key_material("key_history", entry)
            return current_key_text in entry_values or (
                current_raw is not None and current_raw in entry_raws)
        if not any(_represented(k) for k in history):
            if key_id == "legacy":
                raise ValueError("key_id already exists in key_history")
            legacy_algorithm = current.get("algorithm") or (
                "ed25519" if current_raw is not None else "none")
            if not current_values and current_raw is not None:
                # Outgoing material came only from an alternate
                # field; label the legacy entry by its material.
                legacy_algorithm = "ed25519"
            history.append({"key_id": "legacy",
                            "algorithm": legacy_algorithm,
                            "key": current_key_text, "status": "rotated",
                            "created_at": updated.get("created_at", _now())})
            if ((legacy_algorithm == "ed25519" and current_raw is None)
                    or (legacy_algorithm in ("hmac-sha256", "none")
                        and current_raw is not None)):
                tolerated_history_ids.add("legacy")
    for key in history:
        if isinstance(key, dict) and key.get("status") == "active":
            key["status"] = "rotated"
    history.append({"key_id": key_id, "algorithm": "ed25519",
                    "key": canonical_key, "status": "active",
                    "created_at": created_at or _now()})
    updated["key_history"] = history
    updated["public_key"] = {"algorithm": "ed25519", "key": canonical_key}
    # Alternate top-level fields named the outgoing key (checked
    # above); it is represented in key_history now, so drop them
    # rather than leaving stale current material behind.
    for name in _TOP_LEVEL_ALT_FIELDS:
        updated.pop(name, None)
    # Only pre-existing malformed/mislabeled historical entries are
    # tolerated (recovery path above); every other error blocks the
    # rotation.
    errors = [e for e in validate_passport(updated)
              if not any(e.startswith(f"key_history[{kid}]:")
                         for kid in tolerated_history_ids)]
    if errors:
        raise ValueError("; ".join(errors))
    passport.clear()
    passport.update(updated)
    return passport

def revoke_passport_key(passport, key_id, revoked_at=None):
    """Revoke one history key by key_id.

    Works on a copy and only commits on success, so a malformed
    passport (non-list key_history, a non-dict history entry) or
    an unknown key_id raises ValueError with no partial mutation
    -- an entry matched before a malformed one must not stay
    half-revoked. Top-level publicKey/pem/x alternate current
    material is dropped: left behind, it would keep naming a
    current key (the revoked one included) through the
    passport_key fallback even after public_key is cleared."""
    if not isinstance(passport, dict):
        raise ValueError("passport must be an object")
    import copy
    updated = copy.deepcopy(passport)
    history = updated.get("key_history", [])
    if not isinstance(history, list) or any(
            not isinstance(key, dict) for key in history):
        raise ValueError("key_history turi būti objektų sąrašas")
    found = False
    for key in history:
        if key.get("key_id") == key_id:
            key["status"] = "revoked"
            key["revoked_at"] = revoked_at or _now()
            found = True
    if not found:
        raise ValueError("key_id not found")
    for name in _TOP_LEVEL_ALT_FIELDS:
        updated.pop(name, None)
    active = [k for k in history if k.get("status") == "active"]
    if not active:
        updated["public_key"] = {"algorithm": "none", "key": None}
    passport.clear()
    passport.update(updated)
    return passport


def passport_key(passport, key_id=None, historical=False):
    """Return an active key, or a historical key only when asked.

    For new actions (historical=False) retired/non-active material
    is refused wherever it is recorded: a current/alternate claim
    naming a key that retired_keys or a rotated/revoked key_history
    entry carries -- declared, or hidden in any other field of
    that entry (comment/thumbprint/key_id/...) -- returns None,
    as does an algorithm "none"/hmac-sha256 label over Ed25519
    material with no active history entry naming it. Historical
    lookup still returns rotated/revoked material for verifying
    old signatures.
    """
    if not isinstance(passport, dict):
        return None
    history = passport.get("key_history", [])
    if not isinstance(history, list):
        history = []
    # Retired/non-active material: every recognized key in
    # retired_keys and in non-active history entries (any field),
    # plus exact declared strings for unparseable legacy material.
    retired_raws, _retired_errors = _retired_key_material(passport)
    retired_values = set()
    active_declared_raws = set()
    active_values = set()
    has_active = False
    for entry in history:
        if isinstance(entry, str):
            retired_raws |= _recognized_material_raws(entry)
            retired_values.add(entry)
            continue
        if not isinstance(entry, dict):
            continue
        entry_raws, entry_values, _errors, declared_raws = \
            _entry_key_material("key_history", entry)
        if entry.get("status") == "active":
            has_active = True
            active_declared_raws |= declared_raws
            active_values |= set(entry_values)
            # Extra material in the active entry that is not the
            # declared active key is known/retired evidence.
            retired_raws |= entry_raws - declared_raws
        else:
            retired_raws |= entry_raws
            retired_values |= set(entry_values)

    def refused(candidate, algorithm=None, active_match_ok=True):
        """True if candidate must not be used for new actions."""
        if candidate is None or candidate == "":
            return True
        candidate_raws = _recognized_material_raws(candidate)
        if candidate_raws & retired_raws:
            return True
        display, _raw, _ok = _material_field_display(
            candidate, allow_bytes=True)
        if display in retired_values:
            return True
        if algorithm in ("none", "hmac-sha256") and candidate_raws:
            # Mislabeled material is usable only when an active
            # history entry actually names it as the active key
            # (the top-level-x-only shape); otherwise "none" means
            # no key, whatever material is lying around.
            return not (active_match_ok
                        and candidate_raws <= active_declared_raws)
        return False

    # An alternate current claim that conflicts with the declared
    # key or names retired/non-active material makes the current
    # identity ambiguous: refuse rather than picking a winner.
    alt_raws, alt_values, alt_errors = \
        _top_level_alternate_material(passport)
    if alt_errors or alt_raws & retired_raws:
        if not historical:
            return None
    if key_id:
        for entry in history:
            if isinstance(entry, dict) \
                    and entry.get("key_id") == key_id \
                    and (historical
                         or entry.get("status") == "active"):
                for name in _KEY_MATERIAL_FIELDS:
                    if entry.get(name):
                        candidate = entry[name]
                        if not historical and refused(
                                candidate,
                                entry.get("algorithm", "ed25519"),
                                active_match_ok=False):
                            return None
                        return candidate
                return None
        return None
    current = passport.get("public_key") or {}
    if isinstance(current, str):
        return None if refused(current, "ed25519") else current
    if isinstance(current, dict):
        for name in _KEY_MATERIAL_FIELDS:
            if current.get(name):
                candidate = current[name]
                if refused(candidate, current.get("algorithm")):
                    return None
                # With a history present, the current claim must
                # be the active entry's key: a public_key naming
                # some other (rotated/revoked/unknown) key beside
                # an active entry is not the active key.
                candidate_raws = _recognized_material_raws(candidate)
                if alt_raws and candidate_raws \
                        and alt_raws != candidate_raws:
                    return None
                if has_active and candidate_raws and not (
                        candidate_raws & active_declared_raws):
                    return None
                if history and not has_active and candidate_raws:
                    return None
                return candidate
    # Alternate top-level material is a current claim only when it
    # is not retired/non-active material (a top-level x naming a
    # revoked key is refused, not a fallback key).
    for name in _TOP_LEVEL_ALT_FIELDS:
        candidate = passport.get(name)
        if candidate:
            algorithm = current.get("algorithm") \
                if isinstance(current, dict) else None
            if refused(candidate, algorithm):
                return None
            candidate_raws = _recognized_material_raws(candidate)
            if has_active and candidate_raws and not (
                    candidate_raws & active_declared_raws):
                return None
            if history and not has_active and candidate_raws:
                return None
            return candidate
    return None


# ---------------------------------------------------------------- ledger
class Ledger:
    """Append-only hash-chain žurnalas. Įrašo pakeitimas atgaline data
    sulaužo grandinę ir aptinkamas verify_chain()."""

    def __init__(self, entries=None):
        self.entries = list(entries or [])

    @classmethod
    def genesis(cls, timestamp=None):
        ledger = cls()
        ledger._append({
            "type": "genesis", "task_id": None, "worker": None,
            "verifier": None, "action": None, "outcome": None,
            "complexity": None, "on_time": None, "quality": None,
            "evidence": {"note": "VELORA Agent Passport ledger genesis"},
        }, timestamp)
        return ledger

    def _append(self, fields, timestamp=None):
        entry = {
            "index": len(self.entries),
            "entry_id": f"entry-{uuid.uuid4().hex[:12]}",
            "timestamp": timestamp or _now(),
            **fields,
            "prev_hash": self.entries[-1]["hash"] if self.entries
                         else GENESIS_PREV_HASH,
        }
        entry["hash"] = entry_hash(entry)
        self.entries.append(entry)
        return entry

    def append_key_event(self, event_type, agent_id, key_id, new_key_id=None,
                         reason=None, timestamp=None):
        """key.rotate / key.revoke įrašas ledger'yje. Reputacija lieka
        pririšta prie agent_id, ne prie rakto — rotacija jos nenaikina.
        Revoked rakto parašai po revoked_at nebegalioja naujiems veiksmams,
        istoriniai įrašai lieka audituojami."""
        if event_type not in ("key.rotate", "key.revoke"):
            raise ValueError("event_type: key.rotate|key.revoke")
        if not _valid_agent_id(agent_id):
            raise ValueError("agent_id formatas: agent.<vardas>")
        if not key_id:
            raise ValueError("key_id privalomas")
        return self._append({
            "type": event_type, "task_id": None, "worker": agent_id,
            "verifier": None, "action": event_type, "outcome": None,
            "complexity": None, "on_time": None, "quality": None,
            "evidence": {"key_id": key_id, "new_key_id": new_key_id,
                         "reason": reason},
        }, timestamp)

    def append_outcome(self, task_id, worker, verifier, action, outcome,
                       complexity=1, on_time=None, quality=None,
                       evidence=None, timestamp=None):
        """Vienintelis būdas įrašyti rezultatą. Anti-gaming taisyklės čia."""
        if not _valid_task_id(task_id):
            raise ValueError("invalid_input: task_id formatas: 1-128 ASCII "
                             "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome turi būti vienas iš {OUTCOMES}")
        if not _valid_agent_id(worker):
            raise ValueError("worker formatas: agent.<vardas>")
        if not _valid_agent_id(verifier):
            raise ValueError("verifier formatas: agent.<vardas>")
        # Canonical comparison: a lookalike verifier (agent.f0o /
        # agent.f-oo verifying agent.foo) is still self-verification.
        if _is_self_verdict(worker, verifier):
            raise ValueError("anti-gaming: agentas negali tikrinti savo darbo")
        if not (1 <= complexity <= 5):
            raise ValueError("complexity turi būti 1-5")
        if quality is not None and not (0 <= quality <= 1):
            raise ValueError("quality turi būti 0-1")
        # Ta pati užduotis negali duoti balų du kartus.
        for e in self.entries:
            if e.get("task_id") == task_id and e.get("worker") == worker \
                    and e.get("type") == "task_outcome":
                raise ValueError(f"užduotis {task_id} jau įrašyta šiam agentui")
        return self._append({
            "type": "task_outcome", "task_id": task_id, "worker": worker,
            "verifier": verifier, "action": action, "outcome": outcome,
            "complexity": complexity, "on_time": on_time,
            "quality": quality, "evidence": evidence or {},
        }, timestamp)

    def append_from_vap_verify(self, msg, complexity=1, on_time=None,
                               quality=None, timestamp=None):
        """VAP result.verify žinutė -> ledger įrašas.
        msg.from = tikrintojas, msg.to = vykdytojas."""
        if msg.get("protocol") != "VAP" or msg.get("type") != "result.verify":
            raise ValueError("reikia VAP result.verify žinutės")
        task = msg.get("task")
        if not isinstance(task, dict) or not _valid_task_id(task.get("id")):
            raise ValueError("invalid_input: task.id formatas: 1-128 ASCII "
                             "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
        outcome = "verified" if msg.get("verified") is True \
            else "verification_rejected"
        return self.append_outcome(
            task_id=task["id"], worker=msg.get("to"),
            verifier=msg.get("from"), action=task.get("action"),
            outcome=outcome, complexity=complexity, on_time=on_time,
            quality=quality,
            evidence={"vap_message_id": msg.get("message_id"),
                      "reply_to": msg.get("reply_to")},
            timestamp=timestamp)

    def verify_chain(self):
        """Grąžina klaidų sąrašą; tuščias = grandinė sveika."""
        errors = []
        prev = GENESIS_PREV_HASH
        for i, e in enumerate(self.entries):
            if e.get("index") != i:
                errors.append(f"įrašas {i}: blogas index {e.get('index')}")
            if e.get("prev_hash") != prev:
                errors.append(f"įrašas {i}: prev_hash neatitinka grandinės")
            if e.get("hash") != entry_hash(e):
                errors.append(f"įrašas {i}: hash neatitinka turinio (tamper)")
            prev = e.get("hash")
        return errors

    def to_jsonl(self):
        return "".join(canonical(e) + "\n" for e in self.entries)

    @classmethod
    def from_jsonl(cls, text):
        return cls([json.loads(line) for line in text.splitlines()
                    if line.strip()])


# ------------------------------------------------------------- reputacija
def _event_value(entry):
    """Vieno įrašo bazinė vertė prieš tikrintojo svorį ir decay."""
    c = entry.get("complexity") or 1
    if entry["outcome"] == "verified":
        value = c * (entry.get("quality") if entry.get("quality") is not None
                     else 1.0)
        if entry.get("on_time") is False:
            value *= 0.6          # vėlavimas mažina, bet nepanaikina
        return value
    if entry["outcome"] == "failed":
        return -2.0 * c
    return -1.5 * c               # verification_rejected



def analyze_collusion(entries, min_each=3, share_threshold=0.60):
    """Detect reciprocal, dominant verification between agent pairs.

    Pairing is canonical: lookalike spellings of one identity
    (agent.foo / agent.f0o / agent.f-oo) are one party, so
    reciprocal verification split across spellings still aggregates
    into one pair instead of diluting below the thresholds. The
    reported agent_a/agent_b are the first-seen spellings of each
    canonical identity.
    """
    from collections import Counter
    by_worker, directed, representative = Counter(), Counter(), {}
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("outcome") != "verified":
            continue
        worker, verifier = e.get("worker"), e.get("verifier")
        if not worker or not verifier or _is_self_verdict(worker, verifier):
            continue
        worker_canon = _canonical_agent_id(worker)
        verifier_canon = _canonical_agent_id(verifier)
        if worker_canon is None or verifier_canon is None \
                or worker_canon == verifier_canon:
            continue
        representative.setdefault(worker_canon, worker)
        representative.setdefault(verifier_canon, verifier)
        by_worker[worker_canon] += 1
        directed[(worker_canon, verifier_canon)] += 1
    flagged = []
    ordered = sorted(representative)
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            a_by_b, b_by_a = directed[(a, b)], directed[(b, a)]
            if a_by_b < min_each or b_by_a < min_each:
                continue
            a_share, b_share = a_by_b / by_worker[a], b_by_a / by_worker[b]
            if a_share >= share_threshold and b_share >= share_threshold:
                flagged.append({"agent_a": representative[a],
                    "agent_b": representative[b],
                    "a_verified_by_b": a_by_b, "b_verified_by_a": b_by_a,
                    "a_share": round(a_share, 4), "b_share": round(b_share, 4)})
    return {"flagged_pairs": flagged,
            "agents": sorted({x for pair in flagged
                              for x in (pair["agent_a"], pair["agent_b"])})}


def _is_collusive_pair(a, b, analysis):
    """Canonical pair match: lookalikes of a flagged pair still match."""
    a_canon, b_canon = _canonical_agent_id(a), _canonical_agent_id(b)
    if a_canon is None or b_canon is None:
        pair = tuple(sorted((a or "", b or "")))
        return any((p["agent_a"], p["agent_b"]) == pair
                   for p in analysis["flagged_pairs"])
    pair = {a_canon, b_canon}
    return any({_canonical_agent_id(p["agent_a"]),
                _canonical_agent_id(p["agent_b"])} == pair
               for p in analysis["flagged_pairs"])

def reputation(entries, agent_id, passports=None, now=None):
    """Reputacija tik iš ledger įrašų, kuriuose agentas buvo vykdytojas.

    raw   = Σ vertė(įrašas) × tikrintojo_svoris × 0.5^(amžius_dienomis/180)
    score = 50 + 50 × tanh(raw / 10)        (0-100, naujokas = 50)
    confidence = 1 − exp(−svertinių_įvykių / 5)  (kiek score galima tikėti)
    Kanoniniai self-verdict įrašai (worker/verifier lookalike)
    neskaičiuojami visai — žr. _is_self_verdict.
    """
    passports = passports or {}
    now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
    raw, weighted_events = 0.0, 0.0
    counts = {"verified": 0, "failed": 0, "verification_rejected": 0}
    collusion = analyze_collusion(entries)
    collusion_adjusted_events = 0
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("worker") != agent_id:
            continue
        # Legacy lookalike self-verdicts (canonical worker ==
        # verifier) are not counted at all: no score, no counts,
        # for verified, failed and rejected outcomes alike.
        if _is_self_verdict(e.get("worker"), e.get("verifier")):
            continue
        counts[e["outcome"]] += 1
        verifier_passport = passports.get(e.get("verifier")) or {}
        weight = VERIFIER_WEIGHT.get(
            verifier_passport.get("trust_level"), 0.25)
        if e.get("outcome") == "verified":
            # Reciprocal-verification dampening: if A and B verify each
            # other repeatedly within 7 days, each mutual verification
            # counts less: factor = 1 / (1 + reciprocal_count_in_window).
            verifier = e.get("verifier")
            entry_ts = _parse_ts(e["timestamp"])
            # Reciprocal matching is canonical too: a lookalike of
            # the verifier verified by a lookalike of the worker is
            # still reciprocal verification. Canonical self-verdicts
            # among the reciprocal entries do not count either.
            verifier_canon = _canonical_agent_id(verifier)
            agent_canon = _canonical_agent_id(agent_id)
            reciprocal = sum(
                1 for other in entries
                if other.get("type") == "task_outcome"
                and other.get("outcome") == "verified"
                and not _is_self_verdict(other.get("worker"),
                                         other.get("verifier"))
                and ((other.get("worker") == verifier
                      and other.get("verifier") == agent_id)
                     or (verifier_canon is not None
                         and agent_canon is not None
                         and _canonical_agent_id(other.get("worker"))
                         == verifier_canon
                         and _canonical_agent_id(other.get("verifier"))
                         == agent_canon))
                and abs((_parse_ts(other["timestamp"]) - entry_ts).total_seconds()) <= 7 * 86400)
            if reciprocal:
                weight *= 1.0 / (1 + reciprocal)
                collusion_adjusted_events += 1
            if _is_collusive_pair(agent_id, verifier, collusion):
                weight *= 0.1
        age_days = max(0.0, (now_dt - _parse_ts(e["timestamp"])
                             ).total_seconds() / 86400)
        decay = 0.5 ** (age_days / HALF_LIFE_DAYS)
        raw += _event_value(e) * weight * decay
        weighted_events += weight * decay
    score = 50 + 50 * math.tanh(raw / 10)
    confidence = 1 - math.exp(-weighted_events / 5)
    if counts["verified"] < 3:
        level = "newcomer"
    elif score >= 80 and confidence >= 0.7:
        level = "trusted"
    elif score >= 65:
        level = "established"
    elif score < 35:
        level = "at_risk"
    else:
        level = "building"
    return {"agent_id": agent_id, "score": round(score, 2),
            "raw": round(raw, 4), "confidence": round(confidence, 4),
            "level": level, "counts": counts,
            "collusion_flags": [pair for pair in collusion["flagged_pairs"]
                                if _is_self_verdict(agent_id, pair["agent_a"])
                                or _is_self_verdict(agent_id, pair["agent_b"])],
            "collusion_adjusted_events": collusion_adjusted_events}


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


# ------------------------------------------------------- scoped reputation
def scoped_reputation(entries, agent_id, passports=None, now=None):
    """Reputation per capability scope. Ledger entries carry the scope in
    evidence.capability (falls back to action). A documentation star does
    not automatically get trusted rights for infrastructure changes:
    gatekeeper checks should use the scope score, not the global one."""
    scopes = {}
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("worker") != agent_id:
            continue
        if _is_self_verdict(e.get("worker"), e.get("verifier")):
            continue
        scope = (e.get("evidence") or {}).get("capability") or e.get("action") or "general"
        scopes.setdefault(scope, []).append(e)
    result = {}
    for scope, scoped in scopes.items():
        rep = reputation(scoped, agent_id, passports, now)
        result[scope] = {"score": rep["score"], "confidence": rep["confidence"],
                         "verified": rep["counts"]["verified"], "level": rep["level"]}
    return result


# ------------------------------------------------------- delegation tokens
def issue_delegation(issuer, delegate, capability, task_id, expires_at,
                     private_key_pem):
    """Short-lived signed delegation: 'agent.A allows agent.B to do only
    <capability> for <task_id> until <expires_at>'.

    task_id must satisfy the canonical grammar (_valid_task_id), same
    as ledger appends: without it a token could be issued for
    None/123/True/"" and dedup equality would conflate 1 == True ==
    1.0 while "1" stayed a different task. Only issuance is checked;
    verify_delegation is untouched, so already-issued tokens keep
    verifying exactly as before."""
    if not _valid_task_id(task_id):
        raise ValueError("invalid_input: task_id formatas: 1-128 ASCII "
                         "[A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
    import base64
    from cryptography.hazmat.primitives import serialization
    token = {"type": "delegation", "issuer": issuer, "delegate": delegate,
             "capability": capability, "task_id": task_id,
             "expires_at": expires_at, "issued_at": _now()}
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    token["signature"] = {"algorithm": "ed25519",
                          "value": base64.b64encode(
                              key.sign(canonical(token).encode())).decode()}
    return token


def verify_delegation(token, issuer_public_key_pem, capability=None,
                      task_id=None, now=None):
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    body = {k: v for k, v in token.items() if k != "signature"}
    try:
        serialization.load_pem_public_key(issuer_public_key_pem).verify(
            base64.b64decode(token["signature"]["value"]),
            canonical(body).encode())
    except (InvalidSignature, KeyError, ValueError):
        return {"valid": False, "reason": "bad signature"}
    now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
    if _parse_ts(token["expires_at"]) < now_dt:
        return {"valid": False, "reason": "expired"}
    if capability and token.get("capability") != capability:
        return {"valid": False, "reason": "capability mismatch"}
    if task_id and token.get("task_id") != task_id:
        return {"valid": False, "reason": "task mismatch"}
    return {"valid": True, "issuer": token["issuer"],
            "delegate": token["delegate"], "capability": token["capability"]}


# ------------------------------------------------------- verifier slashing
def slash_verifier(ledger, original_entry, auditor, reason, timestamp=None):
    """A higher-level audit overturns a verified outcome: the worker loses
    the credit AND the careless verifier loses reputation (slashing).
    Recorded as a new ledger entry; history is never rewritten.

    The auditor must be canonically independent of both parties:
    a lookalike of the verifier being slashed would make the slash
    entry a canonical self-verdict (never counted), and a lookalike
    of the original worker is an interested party, not an auditor.
    """
    if not isinstance(original_entry, dict) \
            or original_entry.get("outcome") != "verified":
        raise ValueError("only verified outcomes can be overturned")
    if not isinstance(auditor, str) \
            or _canonical_agent_id(auditor) is None:
        raise ValueError("auditor must be an agent id")
    if _is_self_verdict(original_entry.get("verifier"), auditor) \
            or _is_self_verdict(original_entry.get("worker"), auditor):
        raise ValueError(
            "auditor must be independent of worker and verifier "
            "(canonical identity)")
    if not isinstance(original_entry.get("task_id"), str) \
            or not original_entry.get("verifier"):
        raise ValueError("original entry needs task_id and verifier")
    # The derived id must satisfy the same canonical grammar as every
    # other task_id: _append bypasses append_outcome's check, so
    # without this a valid 123-128 char id would mint a >128 char
    # derived id (122 + len(":audit") == 128 is the last valid one).
    # Reject rather than truncate: a capped id could collide with a
    # different task sharing the prefix. Nothing is appended.
    derived_task_id = original_entry["task_id"] + ":audit"
    if not _valid_task_id(derived_task_id):
        raise ValueError(
            "invalid_input: derived task_id "
            f"{derived_task_id!r} violates the canonical task_id "
            "grammar (1-128 ASCII [A-Za-z0-9._:-], first/last "
            "alphanumeric); the ':audit' suffix needs 6 chars of "
            "headroom, so only task_ids up to 122 chars can be slashed")
    return ledger._append({
        "type": "task_outcome", "task_id": derived_task_id,
        "worker": original_entry["verifier"], "verifier": auditor,
        "action": "verifier_slashing", "outcome": "verification_rejected",
        "complexity": original_entry.get("complexity") or 1,
        "on_time": None, "quality": 0.0,
        "evidence": {"overturns": original_entry.get("entry_id"),
                     "original_worker": original_entry.get("worker"),
                     "reason": reason},
    }, timestamp)


# ------------------------------------------------------- selective disclosure
def selective_disclosure(entries, agent_id, passports=None):
    """Prove facts without revealing history: trust level and a verified
    count bucket only — no clients, no task list."""
    rep = reputation(entries, agent_id, passports)
    trust = promoted_trust_level(entries, agent_id, passports)
    count = rep["counts"]["verified"]
    bucket = "10+" if count >= 10 else "5+" if count >= 5 else "1+" if count >= 1 else "0"
    return {"agent_id": agent_id, "trust_level": trust,
            "verified_tasks_bucket": bucket,
            "claim": f"trust_level>={trust} and verified_tasks>={bucket}"}


# ------------------------------------------------------- federated registries
def issue_trust_anchor(registry_id, anchor_public_key_pem, countersigned_by,
                       private_key_pem, expires_at=None):
    """Registry A publishes an anchor; registry B countersigns it (like
    TLS/DNS). Badges from A are then recognizable inside B."""
    import base64
    from cryptography.hazmat.primitives import serialization
    anchor = {"type": "trust_anchor", "registry": registry_id,
              "anchor_public_key": anchor_public_key_pem.decode()
              if isinstance(anchor_public_key_pem, bytes) else anchor_public_key_pem,
              "countersigned_by": countersigned_by,
              "issued_at": _now(), "expires_at": expires_at}
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    anchor["signature"] = {"algorithm": "ed25519",
                           "value": base64.b64encode(
                               key.sign(canonical(anchor).encode())).decode()}
    return anchor


def verify_trust_anchor(anchor, countersigner_public_key_pem, now=None):
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    body = {k: v for k, v in anchor.items() if k != "signature"}
    try:
        serialization.load_pem_public_key(countersigner_public_key_pem).verify(
            base64.b64decode(anchor["signature"]["value"]),
            canonical(body).encode())
    except (InvalidSignature, KeyError, ValueError):
        return {"valid": False, "reason": "bad countersignature"}
    if anchor.get("expires_at"):
        now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
        if _parse_ts(anchor["expires_at"]) < now_dt:
            return {"valid": False, "reason": "expired"}
    return {"valid": True, "registry": anchor["registry"],
            "countersigned_by": anchor["countersigned_by"]}


# ------------------------------------------------------- canary tasks
def canary_check(entries, agent_id, min_samples=3, drop_threshold=0.25):
    """Known-answer canary tasks (evidence.canary=true, quality=correctness).
    Alerts when recent canary quality drops vs the agent's own baseline —
    silent model swap or quality decay."""
    canaries = [e for e in entries
                if e.get("type") == "task_outcome"
                and e.get("worker") == agent_id
                and (e.get("evidence") or {}).get("canary")]
    if len(canaries) < min_samples * 2:
        return {"agent_id": agent_id, "status": "insufficient_data",
                "samples": len(canaries)}
    half = len(canaries) // 2
    baseline = sum(e.get("quality") or 0 for e in canaries[:half]) / half
    recent = sum(e.get("quality") or 0 for e in canaries[half:]) / (len(canaries) - half)
    drop = baseline - recent
    return {"agent_id": agent_id,
            "status": "alert" if drop >= drop_threshold else "ok",
            "baseline_quality": round(baseline, 3),
            "recent_quality": round(recent, 3),
            "samples": len(canaries)}


# ------------------------------------------------------- hardware attestation
ATTESTATION_TYPES = ("yubikey", "tee", "hsm", "none")


def validate_attestation(passport):
    att = passport.get("attestation")
    if att is None:
        return []
    if not isinstance(att, dict) or att.get("type") not in ATTESTATION_TYPES:
        return [f"attestation.type: {'|'.join(ATTESTATION_TYPES)}"]
    if att["type"] != "none" and not att.get("evidence"):
        return ["attestation.evidence privalomas aparatiniam pririšimui"]
    return []


# ------------------------------------------------------- disputes / appeals
def open_dispute(ledger, rejected_entry, reason, timestamp=None):
    """result.dispute: worker appeals a verification_rejected outcome.
    Reviewed by 2-3 independent trusted verifiers (majority decides)."""
    if rejected_entry.get("outcome") != "verification_rejected":
        raise ValueError("only verification_rejected can be disputed")
    return ledger._append({
        "type": "result.dispute", "task_id": rejected_entry["task_id"],
        "worker": rejected_entry["worker"], "verifier": None,
        "action": "result.dispute", "outcome": None, "complexity": None,
        "on_time": None, "quality": None,
        "evidence": {"disputes": rejected_entry.get("entry_id"),
                     "original_verifier": rejected_entry.get("verifier"),
                     "reason": reason, "status": "open",
                     "required_reviewers": 3},
    }, timestamp)


def resolve_dispute(ledger, dispute_entry, reviewers, votes_for_worker,
                    timestamp=None):
    """Majority of independent reviewers decides. Reviewers must not be
    the worker or the original verifier.

    Independence and de-duplication are canonical: lookalike
    spellings of the worker/original verifier are not independent,
    and lookalikes of one reviewer are one reviewer (first spelling
    kept), so a panel cannot be padded with respellings.
    votes_for_worker must be an int within
    0 <= votes <= len(independent reviewers).
    """
    if not isinstance(dispute_entry, dict) \
            or not dispute_entry.get("worker") \
            or not isinstance(dispute_entry.get("task_id"), str):
        raise ValueError("dispute entry needs worker and task_id")
    if not isinstance(reviewers, (list, tuple, set, frozenset)):
        raise ValueError("reviewers must be a list of agent ids")
    worker = dispute_entry["worker"]
    original = (dispute_entry.get("evidence") or {}).get("original_verifier")
    independent, seen_canon = [], set()
    for reviewer in reviewers:
        if not isinstance(reviewer, str) \
                or _canonical_agent_id(reviewer) is None:
            raise ValueError("reviewers must be agent ids")
        if _is_self_verdict(worker, reviewer) \
                or _is_self_verdict(original, reviewer):
            continue
        canon = _canonical_agent_id(reviewer)
        if canon in seen_canon:
            continue
        seen_canon.add(canon)
        independent.append(reviewer)
    if len(independent) < 2:
        raise ValueError("need at least 2 independent reviewers")
    if isinstance(votes_for_worker, bool) \
            or not isinstance(votes_for_worker, int) \
            or not 0 <= votes_for_worker <= len(independent):
        raise ValueError(
            "votes_for_worker must satisfy "
            "0 <= votes <= len(independent reviewers)")
    upheld = votes_for_worker * 2 > len(independent)
    return ledger._append({
        "type": "dispute.resolution", "task_id": dispute_entry["task_id"],
        "worker": worker, "verifier": independent[0],
        "action": "dispute.resolution",
        "outcome": "verified" if upheld else "verification_rejected",
        "complexity": 1, "on_time": None, "quality": 1.0 if upheld else 0.0,
        "evidence": {"dispute": dispute_entry.get("entry_id"),
                     "reviewers": independent,
                     "votes_for_worker": votes_for_worker,
                     "appeal_upheld": upheld},
    }, timestamp)


# ------------------------------------------------------- SLA / cost profile
def sla_metrics(entries, agent_id):
    """Objective performance next to the quality score: on_time rate,
    error rate, average response time (evidence.response_seconds),
    average cost (evidence.cost) and token efficiency."""
    mine = [e for e in entries if e.get("type") == "task_outcome"
            and e.get("worker") == agent_id]
    if not mine:
        return {"agent_id": agent_id, "tasks": 0}
    timed = [e for e in mine if e.get("on_time") is not None]
    responses = [(e.get("evidence") or {}).get("response_seconds") for e in mine]
    responses = [r for r in responses if isinstance(r, (int, float))]
    costs = [(e.get("evidence") or {}).get("cost") for e in mine]
    costs = [c for c in costs if isinstance(c, (int, float))]
    tokens = [(e.get("evidence") or {}).get("tokens") for e in mine]
    tokens = [t for t in tokens if isinstance(t, (int, float))]
    errors = sum(1 for e in mine if e.get("outcome") != "verified")
    return {
        "agent_id": agent_id, "tasks": len(mine),
        "on_time_rate": round(sum(1 for e in timed if e["on_time"]) / len(timed), 3) if timed else None,
        "error_rate": round(errors / len(mine), 3),
        "avg_response_seconds": round(sum(responses) / len(responses), 1) if responses else None,
        "avg_cost": round(sum(costs) / len(costs), 4) if costs else None,
        "avg_tokens": round(sum(tokens) / len(tokens)) if tokens else None,
    }


# ------------------------------------------------------- emergency freeze
def freeze_agent(ledger, agent_id, operator, reason, timestamp=None):
    """Signed status:frozen signal — agent loses the right to take new
    tasks within seconds, without waiting for key revocation."""
    return ledger._append({
        "type": "agent.freeze", "task_id": None, "worker": agent_id,
        "verifier": operator, "action": "agent.freeze", "outcome": None,
        "complexity": None, "on_time": None, "quality": None,
        "evidence": {"status": "frozen", "reason": reason},
    }, timestamp)


def is_frozen(entries, agent_id):
    frozen = False
    for e in entries:
        if e.get("worker") != agent_id:
            continue
        if e.get("type") == "agent.freeze":
            frozen = True
        elif e.get("type") == "agent.unfreeze":
            frozen = False
    return frozen


# ------------------------------------------------------- offline snapshot
def offline_snapshot(entries, agent_id, passports, private_key_pem, signer):
    """Compact signed snapshot (QR/small JSON) to verify trust_level in
    air-gapped networks. Includes ledger root hash as Merkle-style proof
    anchor against the last checkpoint."""
    import base64
    from cryptography.hazmat.primitives import serialization
    rep = reputation(entries, agent_id, passports)
    snapshot = {
        "type": "passport.snapshot", "agent_id": agent_id,
        "trust_level": promoted_trust_level(entries, agent_id, passports),
        "score": rep["score"], "confidence": rep["confidence"],
        "verified_tasks": rep["counts"]["verified"],
        "ledger_entries": len(entries),
        "ledger_root": entries[-1]["hash"] if entries else None,
        "frozen": is_frozen(entries, agent_id),
        "issued_at": _now(), "signer": signer,
    }
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    snapshot["signature"] = {"algorithm": "ed25519",
                             "value": base64.b64encode(
                                 key.sign(canonical(snapshot).encode())).decode()}
    return snapshot


def verify_snapshot(snapshot, signer_public_key_pem):
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    body = {k: v for k, v in snapshot.items() if k != "signature"}
    try:
        serialization.load_pem_public_key(signer_public_key_pem).verify(
            base64.b64decode(snapshot["signature"]["value"]),
            canonical(body).encode())
    except (InvalidSignature, KeyError, ValueError):
        return {"valid": False, "reason": "bad signature"}
    return {"valid": True, "agent_id": snapshot["agent_id"],
            "trust_level": snapshot["trust_level"], "frozen": snapshot["frozen"]}


# ------------------------------------------------------- compliance export
def compliance_export(entries, agent_id=None):
    """One-command audit report (EU AI Act style): which agent did what,
    when, verified by whom. JSON; render to PDF downstream."""
    rows = []
    for e in entries:
        if agent_id and e.get("worker") != agent_id:
            continue
        if e.get("type") not in ("task_outcome", "key.rotate", "key.revoke",
                                 "agent.freeze", "result.dispute"):
            continue
        rows.append({"index": e["index"], "timestamp": e["timestamp"],
                     "agent": e.get("worker"), "action": e.get("action"),
                     "task_id": e.get("task_id"), "outcome": e.get("outcome"),
                     "verified_by": e.get("verifier"), "hash": e["hash"]})
    return {"generated_at": _now(), "agent_id": agent_id,
            "entries": len(rows), "records": rows}


# ------------------------------------------------------- lineage / forking
def lineage_inheritance(entries, predecessor_id, passports=None):
    """v2 inherits part of v1 trust with reduced confidence, keeping a
    cryptographic link (predecessor field in the new passport)."""
    rep = reputation(entries, predecessor_id, passports)
    return {"predecessor": predecessor_id,
            "inherited_score": round(50 + (rep["score"] - 50) * 0.5, 2),
            "inherited_confidence": round(rep["confidence"] * 0.5, 4),
            "note": "half the distance from neutral, half the confidence"}
