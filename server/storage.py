"""SQLite persistence for VELORA task execution.

The REST layer depends on this small repository interface rather than SQLite
specific SQL. A future PostgreSQL adapter can implement the same methods.
"""
import base64
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import unicodedata
from datetime import datetime, timezone, timedelta
from functools import lru_cache


SCHEMA_VERSION = 1


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) if value is not None else None


def _loads(value, default=None):
    return default if value is None else json.loads(value)


# Homoglyph classes folded by the reputation-confidence canonical id
# (server/layers.py _canonical_id): 1/l/I, 0/O, 5/S, 8/B. Registration
# must not issue two distinct ids that canonicalize to one identity.
_CANONICAL_HOMOGLYPH = {"l": "1", "i": "1", "o": "0", "s": "5", "b": "8"}


def canonical_agent_id(agent_id):
    """Canonical identity form of an agent id, or None if unusable.

    Delegates to layers._canonical_id when importable (the exact form
    reputation evidence is compared under, confusables included) so
    the join/registration check can never drift from it. The fallback
    covers the ASCII ids registration allows if storage is ever used
    without the layers module alongside it.
    """
    try:
        from layers import _canonical_id
    except ImportError:
        _canonical_id = None
    if _canonical_id is not None:
        return _canonical_id(agent_id)
    if not isinstance(agent_id, str) or len(agent_id) > 256:
        return None
    out = []
    for ch in unicodedata.normalize("NFKD", agent_id):
        if unicodedata.category(ch) in ("Mn", "Me", "Cf", "Cc"):
            continue
        for folded in ch.casefold():
            folded = _CANONICAL_HOMOGLYPH.get(folded, folded)
            if folded.isalnum():
                out.append(folded)
    return "".join(out) or None


def join_id_rejection(agent_id, existing_ids, reserved_ids):
    """Why a new agent_id must not be issued, or None if it may.

    Returns (http_status, error_code, message). Exact existing ids
    conflict (409 already_registered); exact reserved/bound ids are
    forbidden (403); a fresh id that canonicalizes to an existing or
    reserved id is a lookalike collision (409), because reputation
    evidence treats the two as one identity. Exact-existing wins
    over exact-reserved: ids already in the store are also collected
    into the reserved set at startup, and re-joining one is a
    conflict, not a reservation violation.
    """
    if not isinstance(agent_id, str) or not agent_id:
        return 400, "invalid_input", "agent_id required"
    existing = {i for i in (existing_ids or ()) if isinstance(i, str)}
    reserved = {i for i in (reserved_ids or ()) if isinstance(i, str)}
    if agent_id in existing:
        return 409, "already_registered", "agent_id already registered"
    if agent_id in reserved:
        return 403, "forbidden", "agent_id is reserved"
    canonical = canonical_agent_id(agent_id)
    if canonical:
        for other in existing | reserved:
            if other != agent_id and canonical_agent_id(other) == canonical:
                return (409, "canonical_id_collision",
                        "agent_id is too similar to an existing agent_id "
                        "(lookalike glyphs are treated as one identity)")
    return None


def registration_id_rejection(agent_id, registry_ids, existing_ids,
                              reserved_ids):
    """Issuance check for /v1/agents and /v1/workers registration.

    Exact re-registering an id already in the in-memory registry is
    allowed here -- the registry itself enforces the same-key rule
    for it. Every other id must pass the join issuance check
    (join_id_rejection) against all identity surfaces the caller
    collected into existing_ids/reserved_ids: passport files, every
    stored agent (a joined store-only agent is NOT in the registry,
    so without this an attacker could re-register its id with a
    different key and overwrite the joined identity), relay agents,
    and reserved/bound ids, canonical lookalikes included.
    """
    if isinstance(agent_id, str) and agent_id in {
            i for i in (registry_ids or ()) if isinstance(i, str)}:
        return None
    return join_id_rejection(agent_id, existing_ids, reserved_ids)


def _history_entries(value):
    """Entry list for a retired_keys/key_history field value.

    List stays a list; a bare string/dict is one entry; absent/None
    is empty. Anything else is kept as a single (malformed) entry so
    merging never silently drops recorded history -- downstream
    validation fails closed on it instead.
    """
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    return [value]


def _entry_identity(entry):
    try:
        return json.dumps(entry, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(entry)


# Ed25519 key material identity is the raw 32 bytes, never the text
# encoding: PEM SPKI, DER SPKI base64/base64url and raw
# base64/base64url forms of one key are the same key. Storage cannot
# import the SDK parser (sdk/python is only on the path when rest.py
# adds it; storage is also used standalone), so this is a small
# local extractor mirroring its accepted encodings: strict
# base64/base64url (padding optional but exact if given, no mixed
# alphabets, no non-canonical trailing bits), DER only with the
# exact Ed25519 SPKI prefix, and y in {0, 1, p-1} (either x-sign
# bit) plus non-canonical y >= p points are not valid material.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED25519_P = 2 ** 255 - 19
_B64_STD = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz0123456789+/")
_B64_URL = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz0123456789-_")


def _checked_raw(raw):
    # Mask out the x-sign bit (top bit of the last byte) so both
    # sign variants of each rejected y are covered: y=0/1 with
    # sign=1 are the zero/identity sign-variants and y=p-1 is
    # small-order, exactly as the passport/SDK parsers reject.
    # This is only the cheap material-identity subset: retired
    # material must stay recognizable whatever point it is, so the
    # full prime-order check below is applied at issuance
    # (fresh/recovery in register_agent), not here.
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P or y in (0, 1, _ED25519_P - 1):
        return None
    return raw


# Prime-order check, copied from relay.validate_public_key so storage
# stays standalone (no relay import): a supplied identity key must be
# a prime-order Ed25519 point. Order-4/order-8 and other small-order
# or mixed-order points, off-curve points and non-canonical
# encodings are forgeable/invalid keys and must never be issued.
_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) \
    % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_xrecover(y):
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1,
                           _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if x % 2 != 0:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw):
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (int.from_bytes(raw, "little") >> 255) & 1
    if y >= _ED25519_P:
        raise ValueError("non-canonical y")
    x = _ed25519_xrecover(y)
    if x == 0 and sign:
        raise ValueError("non-canonical x=0 sign=1")
    if x & 1 != sign:
        x = _ED25519_P - x
    if (-x * x + y * y - 1
            - _ED25519_D * x * x * y * y) % _ED25519_P != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _ed25519_to_ext(point):
    x, y = point
    return (x, y, 1, x * y % _ED25519_P)


def _ed25519_from_ext(point):
    x, y, z, _t = point
    zi = pow(z, _ED25519_P - 2, _ED25519_P)
    return (x * zi % _ED25519_P, y * zi % _ED25519_P)


def _ed25519_ext_add(p, q):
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


def _ed25519_scalarmult(point, scalar):
    result = (0, 1, 1, 0)
    addend = _ed25519_to_ext(point)
    while scalar:
        if scalar & 1:
            result = _ed25519_ext_add(result, addend)
        addend = _ed25519_ext_add(addend, addend)
        scalar >>= 1
    return _ed25519_from_ext(result)


_PRIME_ORDER_CACHE = {}


def _is_prime_order_raw(raw):
    """True only for a canonical prime-order Ed25519 point (the
    relay validate_public_key rule): identity/small-order (incl.
    order-4/order-8) and mixed-order points are rejected."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        return False
    raw = bytes(raw)
    cached = _PRIME_ORDER_CACHE.get(raw)
    if cached is not None:
        return cached
    try:
        point = _ed25519_decode_point(raw)
        ok = (point != (0, 1)
              and _ed25519_scalarmult(point, 8) != (0, 1)
              and _ed25519_scalarmult(point, _ED25519_L) == (0, 1))
    except Exception:
        ok = False
    if len(_PRIME_ORDER_CACHE) > 1024:
        _PRIME_ORDER_CACHE.clear()
    _PRIME_ORDER_CACHE[raw] = ok
    return ok


def _decode_b64_strict(text, standard_only=False):
    if not text or any(c in text for c in " \t\r\n"):
        return None
    has_std = any(c in text for c in "+/")
    has_url = any(c in text for c in "-_")
    if has_std and has_url or (standard_only and has_url):
        return None
    alphabet = _B64_URL if has_url else _B64_STD
    core = text.rstrip("=")
    padding = len(text) - len(core)
    if not core or "=" in core or padding > 2 or len(core) % 4 == 1:
        return None
    if any(c not in alphabet for c in core):
        return None
    expected_padding = (-len(core)) % 4
    if padding not in (0, expected_padding):
        return None
    padded = core + "=" * expected_padding
    try:
        decoded = base64.b64decode(
            padded.translate(str.maketrans("-_", "+/"))
            if has_url else padded, validate=True)
    except Exception:
        return None
    reencoded = (base64.urlsafe_b64encode(decoded) if has_url
                 else base64.b64encode(decoded)).decode("ascii")
    if reencoded.rstrip("=") != core:
        return None
    return decoded


def _raw_from_der(der):
    if len(der) != 44 or not der.startswith(_ED25519_SPKI_PREFIX):
        return None
    return _checked_raw(der[len(_ED25519_SPKI_PREFIX):])


def _ed25519_raw(value):
    """Raw 32-byte Ed25519 material for a key value, or None.

    Accepts PEM SPKI text, DER SPKI base64/base64url, raw
    base64/base64url, and raw 32 bytes. Anything else (junk,
    private-key PEM, other-algorithm DER, small-order points)
    is unparseable material and returns None.
    """
    if isinstance(value, (bytes, bytearray)):
        return _checked_raw(bytes(value)) if len(value) == 32 else None
    if not isinstance(value, str):
        return None
    text = value.strip(" \t\r\n")
    if not text:
        return None
    if text.startswith("-----BEGIN"):
        lines = text.splitlines()
        if (len(lines) < 3
                or lines[0] != "-----BEGIN PUBLIC KEY-----"
                or lines[-1] != "-----END PUBLIC KEY-----"):
            return None
        body_lines = lines[1:-1]
        if any(not line or line != line.strip(" \t") or ":" in line
               for line in body_lines):
            return None
        body = "".join(body_lines)
        der = _decode_b64_strict(body, standard_only=True)
        if der is None or base64.b64encode(der).decode("ascii") != body:
            return None
        return _raw_from_der(der)
    if "-----" in text:
        return None
    decoded = _decode_b64_strict(text)
    if decoded is None:
        return None
    if len(decoded) == 32:
        return _checked_raw(decoded)
    return _raw_from_der(decoded)


# Every field name that can carry key material in a history entry,
# a dict public_key, or (publicKey/pem/x) at document top level.
# All are recognized as material so retired material cannot hide
# in a field a reader does not check; conflicting values across
# them are rejected by _validate_history / register_agent.
_KEY_FIELDS = ("key", "public_key", "publicKey", "pem", "x")
_ALT_KEY_FIELDS = ("publicKey", "pem", "x", "public_key_pem",
                   "publicKeyPem", "public_key_b64", "publicKeyB64")


# --------------------------------------- tolerant retired recognition
# Ported from passport/passport.py + sdk/python/vap.py (the relay
# stored-material parser recognizes the same spellings): retired /
# non-active / alternate / already-stored material may be *spelled*
# many ways by other systems, so recognition is tolerant while
# issuance stays strict (_ed25519_raw + prime-order above/below is
# the only way a supplied key is ever issued). Recognized spellings:
# hex/0x (raw, DER SPKI or SSH wire, colon/dash/whitespace-split),
# base64/base64url whitespace- or zero-width/format-char-split with
# excess/misplaced padding, flipped pad bits or mixed alphabets,
# PEM with any label, header lines, blank lines, CRLF or a missing
# END line, OpenSSH "ssh-ed25519 AAAA... comment" and bare SSH wire,
# JWK-ish {"kty":"OKP","crv":"Ed25519","x":...} as dict or JSON
# string (x in any spelling), one level of nesting
# (base64/hex of a PEM/SSH/JWK/hex text), and a dense
# byte-string: an exact 32-char Latin-1 string whose chars are
# the raw bytes (or 44-char Latin-1 DER SPKI). The extracted 32 bytes
# must be a prime-order point: a spelling of a non-prime-order
# point is not recognized material, it is key-like junk (see
# _is_key_like_unparseable) and fails closed in retired entries.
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


def _prime_raw_or_none(raw):
    return bytes(raw) if _is_prime_order_raw(raw) else None


def _raw_from_bytes_tolerant(data):
    """32 raw bytes from raw/DER-SPKI/SSH-wire bytes, else None."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    if len(data) == 32:
        return _prime_raw_or_none(data)
    if len(data) >= 44 and data.startswith(_ED25519_SPKI_PREFIX):
        return _prime_raw_or_none(data[len(_ED25519_SPKI_PREFIX):44])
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
    values = [mapping[name] for name in _KEY_FIELDS
              if mapping.get(name) not in (None, "")]
    if not values:
        return None
    raws = [_ed25519_raw_tolerant(value, depth + 1) for value in values]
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


def _ed25519_raw_tolerant(value, _depth=0):
    """Raw bytes if value spells a prime-order Ed25519 key
    tolerantly, else None. Recognition only (retired/history/
    alternate/already-stored material); never use this to accept a
    supplied/new key -- that is _ed25519_raw + prime-order.
    Never raises."""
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
        return _tolerant_text(text, _depth + 1)
    if not isinstance(value, str):
        return None
    return _tolerant_text(value, _depth)


def _is_key_like_unparseable(value):
    """True for long material that does not parse as a key.

    A retired entry spelled in a way the tolerant parser cannot
    read (mangled base64/hex, PEM/SSH/JWK wrapper around junk, a
    non-prime-order point) might be a retired key in disguise, so
    retired/non-active entries carrying it fail closed. Short
    legacy junk strings (< 40 compact chars) are not key-like and
    keep the old recovery behaviour."""
    if _ed25519_raw_tolerant(value) is not None:
        return False
    if isinstance(value, dict):
        if "kty" in value or "crv" in value:
            return True
        return any(_is_key_like_unparseable(value[name])
                   for name in _KEY_FIELDS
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
            raw = _ed25519_raw_tolerant(bytes(value))
            if raw is not None:
                raws.add(raw)
        for item in value:
            raws |= _recognized_material_raws(item, _depth + 1, _seen)
        return raws
    if isinstance(value, (bytes, bytearray)):
        raws = set()
        raw = _ed25519_raw_tolerant(value)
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
    raw = _ed25519_raw_tolerant(value)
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
        raw = _ed25519_raw_tolerant(token)
        if raw is not None:
            raws.add(raw)
    for token in re.findall(
            r"(?:[0-9a-fA-F]{2}[:-]){31,}[0-9a-fA-F]{2}", value):
        raw = _ed25519_raw_tolerant(token)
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



def _material_display(value):
    """Display/comparison text for one material value: itself for
    strings, the x/key text for a JWK-ish dict, repr otherwise."""
    if isinstance(value, (str, bytes, bytearray)):
        return value
    if isinstance(value, dict) and ("x" in value or "kty" in value):
        for name in _KEY_FIELDS:
            candidate = value.get(name)
            if isinstance(candidate, (str, bytes, bytearray)) \
                    and candidate not in (None, ""):
                return candidate
    return repr(value)


def _sole_tolerant_raw(values):
    raws = [_ed25519_raw_tolerant(value) for value in values]
    if raws and all(raw is not None and raw == raws[0] for raw in raws):
        return raws[0]
    return None


def _entry_key_values(entry):
    """Key values carried by a history entry / public_key field.

    A bare string/bytes is itself; a dict contributes its
    key/public_key/publicKey/pem/x values (all of them, so retired
    material cannot hide in whichever field a reader happens to
    check first). A field value may itself be a JWK-ish dict.
    """
    if isinstance(entry, dict):
        return [entry[name] for name in _KEY_FIELDS
                if entry.get(name) not in (None, "")]
    if entry in (None, ""):
        return []
    return [entry]


def _material_conflicts(values):
    """True if material values do not all name the same key.

    Values naming one raw key in different (tolerant) spellings
    agree; a parseable value next to junk, two different raw keys,
    or two different junk strings conflict (ambiguous
    identity/history). Identical junk strings agree -- legacy junk
    is preserved.
    """
    if len(values) < 2:
        return False
    displays = [_material_display(value) for value in values]
    if all(display == displays[0] for display in displays):
        return False
    raws = [_ed25519_raw_tolerant(value) for value in values]
    return any(raw is None for raw in raws) or len(set(raws)) > 1


def _entry_status(entry):
    if isinstance(entry, dict):
        status = entry.get("status")
        if isinstance(status, str):
            return status.strip().casefold()
    return None


def _validate_history_entry(field, entry):
    """Fail closed on one malformed retired_keys/key_history entry.

    An entry is a bare string (short legacy junk strings are
    preserved) or a dict carrying key material in
    key/public_key/publicKey/pem/x as a string or JWK-ish dict, all
    fields naming the same material in any tolerant spelling.
    Nested lists, ints, empty dicts, dicts of entries, a
    list/non-JWK-dict/int as the key value, and non-string
    algorithm/status all raise ValueError instead of being
    ignored, so retired material cannot hide inside a malformed
    container (mirrors the vap Registry history validation). A
    retired/non-active entry (every retired_keys entry; a
    key_history entry whose status is not active) carrying
    key-like unparseable material also fails closed: it may be a
    retired key spelled in a way recognition cannot read.
    """
    retired = field == "retired_keys" or _entry_status(entry) != "active"
    if isinstance(entry, str):
        if retired and _is_key_like_unparseable(entry):
            raise ValueError(
                f"invalid_{field}: key-like unparseable retired "
                "material (fail closed)")
        return
    if not isinstance(entry, dict):
        raise ValueError(f"invalid_{field}")
    values = []
    for name in _KEY_FIELDS:
        if name not in entry:
            continue
        value = entry[name]
        if value is None or value == "":
            continue
        if not isinstance(value, str) and not (
                isinstance(value, dict)
                and ("x" in value or "kty" in value)):
            raise ValueError(f"invalid_{field}")
        values.append(value)
    if not values or _material_conflicts(values):
        raise ValueError(f"invalid_{field}")
    for mapping in [entry] + [v for v in values if isinstance(v, dict)]:
        kty, crv = mapping.get("kty"), mapping.get("crv")
        if kty is not None and not (
                isinstance(kty, str) and kty.casefold() == "okp"):
            raise ValueError(f"invalid_{field}")
        if crv is not None and not (
                isinstance(crv, str) and crv.casefold() == "ed25519"):
            raise ValueError(f"invalid_{field}")
    algorithm = entry.get("algorithm")
    if algorithm is not None and (
            not isinstance(algorithm, str) or not algorithm.strip()):
        raise ValueError(f"invalid_{field}")
    status = entry.get("status")
    if status is not None and not isinstance(status, str):
        raise ValueError(f"invalid_{field}")
    if retired and _ed25519_raw_tolerant(entry) is None and (
            _is_key_like_unparseable(entry)
            or any(_is_key_like_unparseable(value) for value in values)):
        raise ValueError(
            f"invalid_{field}: key-like unparseable retired "
            "material (fail closed)")


def _validate_history(field, value):
    """Fail closed on a malformed retired_keys/key_history field.

    Accepted shapes: absent/None, a bare string, a single dict
    entry, or a list of string/dict entries. Anything else (int,
    tuple, set, nested containers, dict of entries) raises
    ValueError before anything is stored.
    """
    if value is None:
        return
    if isinstance(value, (str, dict)):
        _validate_history_entry(field, value)
        return
    if isinstance(value, list):
        for entry in value:
            _validate_history_entry(field, entry)
        return
    raise ValueError(f"invalid_{field}")


def _retired_material(retired_keys_value, key_history_value):
    """(raw set, exact-string set) of retired/non-active material.

    retired_keys entries are retired by field name; key_history
    entries with any status other than active (rotated, revoked,
    missing) are non-active. Unparseable legacy strings are kept
    as exact strings so they still match themselves.
    """
    raws, strings = set(), set()
    entries = list(_history_entries(retired_keys_value))
    history_entries = _history_entries(key_history_value)
    entries += [entry for entry in history_entries
                if _entry_status(entry) != "active"]
    for entry in entries:
        # Every recognized key anywhere in the entry -- declared
        # decoy plus a retired key hidden in comment/thumbprint/
        # key_id/public_key_pem/nested metadata -- counts retired.
        raws |= _recognized_material_raws(entry)
        for value in _entry_key_values(entry):
            display = _material_display(value)
            if isinstance(display, str):
                strings.add(display)
    for entry in history_entries:
        if _entry_status(entry) == "active":
            # Extra material in the active entry beyond its
            # declared key is retired/known evidence.
            declared = {raw for raw in
                        (_ed25519_raw_tolerant(value)
                         for value in _entry_key_values(entry))
                        if raw is not None}
            raws |= _recognized_material_raws(entry) - declared
    return raws, strings


def _union_history(existing_value, supplied_value, field,
                   current_key=None):
    """Union of two history field values: existing first, then any
    supplied entries not already present. Re-registering can add
    history, never strip it. Key comparison is by raw Ed25519
    material across every tolerant spelling (see
    _ed25519_raw_tolerant), with
    exact-string matching kept for unparseable legacy entries.

    retired_keys entries for material already present under another
    encoding collapse to the first (existing) entry. For
    key_history, if the same material appears with both an active
    and a non-active status -- a rotation marking the old entry
    rotated, or a re-activation attempt against a revoked entry,
    in any encoding -- the active copy is dropped: the non-active
    record is the one that must survive, and two entries for one
    key with conflicting status would make the document invalid
    downstream. An active entry whose material is not the current
    public_key (current_key, when given) is kept but marked
    rotated, so supplied history alone can never make another key
    the active one; duplicate active entries for the current key
    collapse to the last (supplied) one.
    """
    merged, seen = [], set()
    seen_retired_raws = set()
    for entry in (_history_entries(existing_value)
                  + _history_entries(supplied_value)):
        identity = _entry_identity(entry)
        if identity in seen:
            continue
        if field == "retired_keys":
            # Collapse only when every recognized key in the entry
            # (hidden fields included) is already represented, so
            # a decoy entry carrying a second retired key in a
            # comment is never dropped as a duplicate.
            raws = _recognized_material_raws(entry)
            if raws and raws <= seen_retired_raws:
                continue  # same retired material, another encoding
            seen_retired_raws |= raws
        seen.add(identity)
        merged.append(entry)
    if field != "key_history":
        return merged
    non_active_raws, non_active_strings = _retired_material(
        None, merged)
    current_raw = _ed25519_raw_tolerant(current_key)
    current_strings = {_material_display(value)
                       for value in _entry_key_values(current_key)
                       if isinstance(_material_display(value), str)}
    kept = []
    for entry in merged:
        if _entry_status(entry) == "active":
            values = _entry_key_values(entry)
            raws = {raw for raw in (_ed25519_raw_tolerant(value)
                                    for value in values)
                    if raw is not None}
            strings = {_material_display(value) for value in values
                       if isinstance(_material_display(value), str)}
            if raws & non_active_raws or strings & non_active_strings:
                continue  # re-activation of retired material
            is_current = bool(values) and all(
                (current_raw is not None
                 and _ed25519_raw_tolerant(value) == current_raw)
                or (isinstance(value, str)
                    and value in current_strings)
                for value in values)
            if current_key is not None and not is_current \
                    and isinstance(entry, dict):
                entry = dict(entry, status="rotated")
        kept.append(entry)
    # Collapse duplicate active entries for one material (the
    # supplied/last one wins, mirroring the registry union).
    active_positions = {}
    for index, entry in enumerate(kept):
        if _entry_status(entry) == "active":
            for value in _entry_key_values(entry):
                raw = _ed25519_raw_tolerant(value)
                if raw is not None:
                    active_positions[raw] = index
    def _superseded_active(index, entry):
        if _entry_status(entry) != "active":
            return False
        raws = {raw for raw in (_ed25519_raw_tolerant(value)
                                for value in _entry_key_values(entry))
                if raw is not None}
        return bool(raws) and all(
            active_positions.get(raw) != index for raw in raws)
    return [entry for index, entry in enumerate(kept)
            if not _superseded_active(index, entry)]


class SQLiteStore:
    """Thread-safe SQLite repository with transactional task claiming."""

    def __init__(self, path=":memory:"):
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
        self.migrate()

    def close(self):
        with self._lock:
            self._conn.close()

    def migrate(self):
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY, document TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                    public_key TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL,
                    FOREIGN KEY(agent_id) REFERENCES agents(id)
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, created_by TEXT NOT NULL, action TEXT NOT NULL,
                    payload TEXT NOT NULL, status TEXT NOT NULL, assigned_worker TEXT,
                    lease_until TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 3, timeout_seconds INTEGER NOT NULL DEFAULT 300,
                    result TEXT, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    FOREIGN KEY(created_by) REFERENCES agents(id)
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_status_action ON tasks(status, action);
                CREATE INDEX IF NOT EXISTS idx_tasks_worker ON tasks(assigned_worker, status);
                CREATE TABLE IF NOT EXISTS task_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                    old_status TEXT, new_status TEXT NOT NULL, actor TEXT, detail TEXT,
                    created_at TEXT NOT NULL, FOREIGN KEY(task_id) REFERENCES tasks(id)
                );
                CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, id);
                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY, sender TEXT, recipient TEXT,
                    message_type TEXT, document TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                    worker_id TEXT, attempt INTEGER NOT NULL, started_at TEXT,
                    finished_at TEXT, status TEXT NOT NULL, result TEXT, error TEXT,
                    FOREIGN KEY(task_id) REFERENCES tasks(id)
                );
                CREATE TABLE IF NOT EXISTS heartbeats (
                    worker_id TEXT PRIMARY KEY, last_seen TEXT NOT NULL, status TEXT,
                    detail TEXT
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, event TEXT NOT NULL,
                    resource_type TEXT, resource_id TEXT, detail TEXT, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS replay_nonces (
                    namespace TEXT NOT NULL, identity TEXT NOT NULL, nonce TEXT NOT NULL,
                    expires_at REAL NOT NULL, PRIMARY KEY(namespace, identity, nonce)
                );
                CREATE INDEX IF NOT EXISTS idx_replay_nonces_expiry ON replay_nonces(expires_at);
                CREATE TABLE IF NOT EXISTS seed_nonces (
                    context_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL,
                    commitment TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_hash TEXT PRIMARY KEY, plan TEXT NOT NULL, label TEXT,
                    rate_per_minute INTEGER NOT NULL DEFAULT 600,
                    created_at TEXT NOT NULL, revoked_at TEXT, last_used_at TEXT
                );
            """)
            self._conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (?, ?)", (SCHEMA_VERSION, _now()))

    def consume_nonce(self, namespace, identity, nonce, expires_at, now=None):
        """Atomically accept a nonce once across restarts on this SQLite database."""
        now = datetime.now(timezone.utc).timestamp() if now is None else float(now)
        if not all(isinstance(v, str) and v for v in (namespace, identity, nonce)):
            return False
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
                self._conn.execute(
                    "INSERT INTO replay_nonces(namespace,identity,nonce,expires_at) VALUES(?,?,?,?)",
                    (namespace, identity, nonce, float(expires_at)))
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False
            except Exception:
                self._conn.rollback()
                raise

    def get_or_create_seed_nonce(self, context_hash, nonce, commitment):
        """First nonce for a context wins, forever: re-calling an assignment
        endpoint returns the same nonce, so nobody can re-roll the seed."""
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO seed_nonces(context_hash,nonce,commitment,created_at)"
                " VALUES(?,?,?,?)", (context_hash, nonce, commitment, _now()))
            row = self._conn.execute(
                "SELECT nonce, commitment FROM seed_nonces WHERE context_hash=?",
                (context_hash,)).fetchone()
            return row["nonce"], row["commitment"]

    def _audit(self, actor, event, resource_type=None, resource_id=None, detail=None):
        self._conn.execute("INSERT INTO audit_events(actor,event,resource_type,resource_id,detail,created_at) VALUES(?,?,?,?,?,?)",
                           (actor, event, resource_type, resource_id, _json(detail), _now()))

    def register_agent(self, agent):
        """Insert or update an agent document; returns the stored doc.

        The store layer protects history, status and the identity
        key even when the caller did not merge first:
        retired_keys/key_history are the raw-material union of the
        existing and supplied documents (re-registering with
        empty/absent history never strips retired material, in any
        encoding), an existing non-active status is never laundered
        back to active by a supplied document, and the public_key
        can never be swapped or dropped by re-registering -- a
        supplied absent key keeps the existing one, the same raw
        material in another encoding keeps the existing encoding,
        and any different supplied key raises
        ValueError("key_change_requires_rotate") instead of
        overwriting the identity (rotation is a signed flow, not a
        re-registration side effect; this holds for suspended
        agents and retired material alike). The only key-setting
        updates allowed are recovery where the existing key is
        absent, unparseable junk or a non-prime-order point and the
        supplied key is prime-order Ed25519 material that is not
        retired. A fresh agent whose supplied public_key is present
        but unparseable, ambiguous or not prime-order (junk, an
        order-4/order-8 or other small/mixed-order or off-curve
        point, a tolerant-only spelling, or a dict whose
        key/public_key/publicKey/pem/x values conflict) is
        rejected outright -- junk identity keys are
        never issued, so the junk-recovery path only ever has to
        deal with pre-existing legacy rows, and it recovers only to
        a prime-order key. Malformed retired_keys/key_history
        containers (supplied or already stored: nested lists,
        dicts of entries, ints, empty dicts, a list as the key,
        conflicting material fields) fail closed before anything
        is stored; short legacy junk history strings are
        preserved, but key-like unparseable retired/non-active
        material (history or agent_keys rows) fails closed.
        Retired/non-active/alternate/already-stored material is
        recognized tolerantly in every spelling (hex/0x/DER-hex,
        split/excess-padded/pad-bit-flipped base64, any-label PEM
        with headers, SSH, JWK x), every material field
        (key/public_key/publicKey/pem/x, top-level alternate
        fields included), and any other field of a retired/
        non-active entry dict or the document top level
        (comment/thumbprint/key_id/public_key_pem/nested
        metadata, decoy declared key included), while a supplied
        key is only ever
        issued in a strict prime-order encoding. A supplied key
        that is retired/non-active material in the existing or
        supplied history or a non-active agent_keys row (any
        spelling) is always rejected, recovery included. Recovery from
        suspended/revoked status is administrator-led. The caller's
        dict is not mutated.
        """
        def sole_raw(values):
            raws = [_ed25519_raw(value) for value in values]
            if raws and all(raw is not None and raw == raws[0]
                            for raw in raws):
                return raws[0]
            return None

        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing_row = self._conn.execute("SELECT document FROM agents WHERE id=?", (agent["id"],)).fetchone()
                existing = _loads(existing_row["document"]) if existing_row else None
                document = dict(agent)
                # Malformed history containers fail closed before
                # anything is stored or merged, supplied or already
                # stored alike: retired material must not hide in a
                # nested list / dict-of-entries / int / empty dict /
                # list-valued key, and key/public_key/publicKey/pem/x
                # fields naming different material conflict. Short
                # legacy junk history strings pass and are
                # preserved; key-like unparseable retired
                # material fails closed.
                for field in ("retired_keys", "key_history"):
                    if field in document:
                        _validate_history(field, document[field])
                    if existing and field in existing:
                        _validate_history(field, existing[field])
                supplied_values = _entry_key_values(
                    document.get("public_key"))
                # Issuance is strict: supplied_raw only ever comes
                # from the strict parser (canonical PEM/DER/raw
                # base64/base64url). Tolerant spellings of a
                # supplied key are recognition-only -- they can
                # match retired/existing material and be rejected
                # for it, never be issued as a fresh/recovery key.
                supplied_raw = sole_raw(supplied_values)
                supplied_tolerant_raw = _sole_tolerant_raw(
                    supplied_values)
                supplied_strings = {
                    _material_display(value) for value in supplied_values
                    if isinstance(_material_display(value), str)}
                existing_values = (_entry_key_values(
                    existing.get("public_key")) if existing else [])
                existing_raw = sole_raw(existing_values)
                # Already-stored current material is recognized
                # tolerantly: a hex/SSH/JWK-spelled current key is
                # still that key, so replacing it via register is
                # a key change, not junk recovery.
                existing_public_tolerant_raw = (
                    _ed25519_raw_tolerant(existing.get("public_key"))
                    if existing_values else None)
                existing_strings = {
                    _material_display(value) for value in existing_values
                    if isinstance(_material_display(value), str)}

                def alt_values(doc):
                    if not doc:
                        return []
                    return [doc[name] for name in _ALT_KEY_FIELDS
                            if doc.get(name) not in (None, "")]

                def check_alt_shape(values):
                    if any(not isinstance(value, str) and not (
                            isinstance(value, dict)
                            and ("x" in value or "kty" in value))
                           for value in values) \
                            or _material_conflicts(values):
                        raise ValueError("invalid_public_key")

                supplied_alt_values = alt_values(document)
                existing_alt_values = alt_values(existing)
                check_alt_shape(supplied_alt_values)
                check_alt_shape(existing_alt_values)
                supplied_alt_raw = _sole_tolerant_raw(
                    supplied_alt_values)
                existing_alt_raw = _sole_tolerant_raw(
                    existing_alt_values)
                existing_strings |= {
                    _material_display(value)
                    for value in existing_alt_values
                    if isinstance(_material_display(value), str)}
                # Top-level publicKey/pem/x alternate current
                # material counts everywhere: supplied alternate
                # material must name the supplied public_key (in
                # any tolerant spelling) -- alternate-only is not
                # a keyless registration hiding a current key, and
                # disagreeing alternate material is ambiguous.
                # Already-stored alternate material must name the
                # stored public_key; alternate-only stored material
                # is the current key for same-key/key-change
                # purposes.
                supplied_alt_scan = set()
                for value in supplied_alt_values:
                    supplied_alt_scan |= \
                        _recognized_material_raws(value)
                existing_alt_scan = set()
                for value in existing_alt_values:
                    existing_alt_scan |= \
                        _recognized_material_raws(value)
                if supplied_alt_values and (
                        not supplied_values
                        or supplied_raw is None
                        or supplied_alt_raw != supplied_raw
                        or (supplied_alt_scan
                            and supplied_alt_scan != {supplied_raw})):
                    raise ValueError("invalid_public_key")
                if existing_alt_values and existing_values and (
                        existing_alt_raw
                        != existing_public_tolerant_raw
                        or (existing_alt_scan and existing_alt_scan
                            != {existing_public_tolerant_raw})):
                    raise ValueError("invalid_public_key")
                existing_current_raw = (
                    existing_alt_raw if existing_alt_values
                    else existing_public_tolerant_raw)
                # Fresh issuance: a supplied public_key must be one
                # unambiguous prime-order Ed25519 key in a strict
                # encoding. Absent / None / "" stays allowed
                # (keyless join), but junk, tolerant-only spellings
                # (hex/SSH/JWK/split or excess-padded base64,
                # any-label PEM), order-4/order-8 and other
                # small/mixed-order or off-curve points, and dicts
                # carrying conflicting key/public_key/publicKey/
                # pem/x material (or a non-Ed25519 algorithm/kty/
                # crv label, or no key at all) must not be
                # persisted as an identity. The empty/mislabeled
                # dict forms are rejected for existing agents too
                # (unless byte-identical to the stored value);
                # conflicting/non-string material fields are
                # rejected unconditionally. Recovery from a
                # junk/non-prime key is only to a strict prime-order
                # key (enforced in the existing-agent branch below).
                supplied_key = document.get("public_key")
                if supplied_key is not None and supplied_key != "":
                    algorithm_ok = True
                    if isinstance(supplied_key, dict):
                        if any(name in supplied_key
                               and supplied_key[name] not in (None, "")
                               and not isinstance(supplied_key[name], str)
                               for name in _KEY_FIELDS) \
                                or _material_conflicts(supplied_values):
                            raise ValueError("invalid_public_key")
                        if "algorithm" in supplied_key:
                            algorithm = supplied_key["algorithm"]
                            algorithm_ok = (
                                isinstance(algorithm, str)
                                and algorithm.strip().casefold()
                                == "ed25519")
                        kty, crv = (supplied_key.get("kty"),
                                    supplied_key.get("crv"))
                        if kty is not None and not (
                                isinstance(kty, str)
                                and kty.casefold() == "okp"):
                            algorithm_ok = False
                        if crv is not None and not (
                                isinstance(crv, str)
                                and crv.casefold() == "ed25519"):
                            algorithm_ok = False
                    if not algorithm_ok or not supplied_values:
                        if existing is None or supplied_key != \
                                existing.get("public_key"):
                            raise ValueError("invalid_public_key")
                    elif existing is None and (
                            supplied_raw is None
                            or not _is_prime_order_raw(supplied_raw)):
                        raise ValueError("invalid_public_key")
                # Retired material from every surface, recognized
                # tolerantly in every spelling/field: existing and
                # supplied history, plus non-active agent_keys rows
                # (any spelling; excluding material that is also
                # the active row, an artifact of past encoding
                # churn -- but a revoked row still blocks recovery
                # to that material even then, below). Key-like
                # unparseable agent_keys rows fail closed before
                # anything is stored (checked against the final
                # key below, so an exact legacy identity string
                # already stored is the one exception).
                retired_raws, retired_strings = _retired_material(
                    existing.get("retired_keys") if existing else None,
                    existing.get("key_history") if existing else None)
                supplied_retired_raws, supplied_retired_strings = \
                    _retired_material(document.get("retired_keys"),
                                      document.get("key_history"))
                retired_raws |= supplied_retired_raws
                retired_strings |= supplied_retired_strings
                # Recognized material in any other top-level
                # field (comment/thumbprint/key_id/nested
                # metadata, an extra field of a dict public_key)
                # naming anything but the current key is retired
                # evidence, supplied or already stored alike.
                supplied_extra_raws = _top_level_extra_material(
                    document)
                existing_extra_raws = _top_level_extra_material(
                    existing) if existing else set()
                retired_raws |= supplied_extra_raws - {
                    raw for raw in (supplied_raw,
                                    supplied_tolerant_raw)
                    if raw is not None}
                retired_raws |= existing_extra_raws - (
                    {existing_current_raw}
                    if existing_current_raw is not None else set())
                active_table_raws, active_table_strings = set(), set()
                table_retired_raws, table_retired_strings = set(), set()
                key_like_table_rows = []
                for row in self._conn.execute(
                        "SELECT id, public_key, status FROM agent_keys"
                        " WHERE agent_id=?", (agent["id"],)):
                    raw = _ed25519_raw_tolerant(row["public_key"])
                    status = (row["status"].strip().casefold()
                              if isinstance(row["status"], str)
                              else None)
                    if status == "active":
                        if raw is not None:
                            active_table_raws.add(raw)
                        if isinstance(row["public_key"], str):
                            active_table_strings.add(row["public_key"])
                    else:
                        if raw is not None:
                            table_retired_raws.add(raw)
                        if isinstance(row["public_key"], str):
                            table_retired_strings.add(
                                row["public_key"])
                    if _is_key_like_unparseable(row["public_key"]):
                        key_like_table_rows.append(
                            (row["id"], row["public_key"], status))
                retired_raws |= (table_retired_raws
                                 - active_table_raws)
                retired_strings |= (table_retired_strings
                                    - active_table_strings)
                if supplied_values and (
                        (supplied_tolerant_raw is not None
                         and supplied_tolerant_raw in retired_raws)
                        or (supplied_raw is not None
                            and supplied_raw in retired_raws)
                        or supplied_strings & retired_strings
                        or (supplied_raw is not None
                            and supplied_raw in table_retired_raws
                            and supplied_raw != existing_current_raw)):
                    raise ValueError(
                        "historical key material must not be re-used")
                if existing:
                    if not supplied_values:
                        # Supplied absent keeps the existing key;
                        # supplied history must not retire it either
                        # (in any tolerant spelling/field).
                        if (existing_current_raw is not None
                                and existing_current_raw
                                in supplied_retired_raws) or (
                                existing_strings
                                & supplied_retired_strings):
                            raise ValueError(
                                "key_change_requires_rotate")
                        if existing_values:
                            document["public_key"] = \
                                existing.get("public_key")
                    elif supplied_values == existing_values or (
                            supplied_raw is not None and supplied_raw
                            in (existing_raw, existing_current_raw)):
                        # Same material, any strict encoding (the
                        # stored key itself may be spelled
                        # tolerantly): keep the originally stored
                        # encoding. Alternate-only stored material
                        # keeps the supplied strict public_key,
                        # canonicalizing the identity field.
                        if existing_values:
                            document["public_key"] = \
                                existing.get("public_key")
                    elif existing_current_raw is not None or (
                            existing_raw is not None
                            and _is_prime_order_raw(existing_raw)):
                        raise ValueError("key_change_requires_rotate")
                    elif supplied_raw is None \
                            or not _is_prime_order_raw(supplied_raw) \
                            or {raw for raw in active_table_raws
                                if raw != supplied_raw}:
                        # Existing key absent/junk/non-prime-order:
                        # recovery only with strict prime-order,
                        # non-retired material that does not
                        # contradict a known prime-order active
                        # table key (recognized in any spelling).
                        # An order-4/order-8 (or other
                        # small/mixed/off-curve) or tolerant-only
                        # supplied key is never issued here either.
                        raise ValueError("key_change_requires_rotate")
                    # else: absent/junk/non-prime-key recovery,
                    # supplied prime-order key becomes the identity.
                final_key = document.get("public_key")
                final_values = _entry_key_values(final_key)
                final_raw = _ed25519_raw_tolerant(final_key) \
                    if final_values else None
                final_strings = {
                    _material_display(value) for value in final_values
                    if isinstance(_material_display(value), str)}
                # Existing extra-field retired evidence must not
                # be stripped by a supplied document that omits
                # or overwrites the field carrying it: persist
                # any such material into retired_keys explicitly.
                if existing:
                    represented = (
                        _top_level_extra_material(document)
                        | supplied_retired_raws
                        | _retired_material(
                            existing.get("retired_keys"),
                            existing.get("key_history"))[0]
                        | table_retired_raws)
                    lost_extra = (existing_extra_raws - {
                        raw for raw in (existing_current_raw,
                                        final_raw)
                        if raw is not None}) - represented
                    if lost_extra:
                        pems = [
                            "-----BEGIN PUBLIC KEY-----\n"
                            + base64.b64encode(
                                _ED25519_SPKI_PREFIX + raw
                            ).decode("ascii")
                            + "\n-----END PUBLIC KEY-----\n"
                            for raw in sorted(lost_extra)]
                        document["retired_keys"] = (
                            _history_entries(
                                document.get("retired_keys"))
                            + pems)
                for field in ("retired_keys", "key_history"):
                    if (existing and (field in existing
                                      or field in document)) \
                            or (not existing and field in document):
                        document[field] = _union_history(
                            existing.get(field) if existing else None,
                            document.get(field), field,
                            current_key=(final_key if final_values
                                         else existing_alt_values[0]
                                         if existing_alt_values
                                         else final_key))
                        # The union can turn a stale active entry
                        # rotated; if that entry is key-like
                        # unparseable it is now retired material
                        # that cannot be read -- fail closed
                        # instead of storing it.
                        _validate_history(field, document[field])
                # Preserve already-stored alternate current
                # material the supplied document omits, when it
                # still names the final key (or there is no final
                # public_key and it is the stored current key).
                if existing_alt_values and not any(
                        name in document for name in _ALT_KEY_FIELDS):
                    if existing_alt_raw is not None and (
                            not final_values
                            or existing_alt_raw == final_raw):
                        for name in _ALT_KEY_FIELDS:
                            if existing.get(name) not in (None, ""):
                                document[name] = existing[name]
                # An active key-like row that exactly mirrors the
                # stored legacy identity is that identity (e.g. a
                # non-prime-order point): recovery away from it is
                # allowed and the row is removed below instead of
                # being rotated into key-like retired material
                # that would brick every later registration. Any
                # other key-like row fails closed.
                if any(value not in final_strings and not (
                        status == "active"
                        and value in existing_strings)
                       for _row_id, value, status
                       in key_like_table_rows):
                    raise ValueError(
                        "invalid_agent_keys: key-like unparseable "
                        "retired material (fail closed)")
                if final_values and \
                        active_table_raws - {final_raw}:
                    # A prime-order active agent_keys row naming a
                    # different key is a contradictory current-key
                    # surface: fail closed instead of rotating it
                    # away as a re-registration side effect.
                    raise ValueError("key_change_requires_rotate")
                if existing:
                    existing_status = existing.get("status")
                    normalized = (existing_status.strip().casefold()
                                  if isinstance(existing_status, str) else None)
                    if existing_status is not None and normalized != "active":
                        document["status"] = (normalized
                                              if normalized is not None
                                              else existing_status)
                if document.get("status") is None:
                    document["status"] = "active"
                self._conn.execute("INSERT INTO agents(id,document,status,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET document=excluded.document,status=excluded.status,updated_at=excluded.updated_at",
                                   (document["id"], _json(document), document.get("status", "active"), now))
                if final_values and final_raw is not None:
                    # Only prime-order identity material gets an
                    # active agent_keys row; a legacy junk/non-prime
                    # identity kept by exact re-register must not
                    # create a key-like row that blocks recovery.
                    if not (final_raw in active_table_raws
                            or final_strings & active_table_strings):
                        for row_id, value, status in \
                                key_like_table_rows:
                            if status == "active" and \
                                    value in existing_strings and \
                                    value not in final_strings:
                                self._conn.execute(
                                    "DELETE FROM agent_keys WHERE id=?",
                                    (row_id,))
                        column_key = next(
                            (value for value in final_values
                             if isinstance(value, str)),
                            _json(final_key))
                        self._conn.execute("UPDATE agent_keys SET status='rotated' WHERE agent_id=? AND status='active'", (document["id"],))
                        self._conn.execute("INSERT INTO agent_keys(agent_id,public_key,status,created_at) VALUES(?,?,?,?)", (document["id"], column_key, "active", now))
                self._audit(document["id"], "agent.register", "agent", document["id"])
                self._conn.commit()
                return document
            except Exception:
                self._conn.rollback()
                raise

    def agent_retired_key_raws(self, agent_id):
        """(raw set, blocked) of non-active agent_keys material.

        A rotated/revoked/etc. row retires its material (recognized
        tolerantly, any spelling) even if a stale document still
        lists it as current. The one exception mirrors
        register_agent: a merely rotated row whose material is
        also the active row is encoding churn, not retirement --
        but a revoked row retires its material regardless.
        ``blocked`` is True when a non-active row carries key-like
        unparseable material: it may be a retired key in an
        unreadable spelling, so callers must fail closed."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT public_key, status FROM agent_keys"
                " WHERE agent_id=?", (agent_id,)).fetchall()
        active_raws, non_active, blocked = set(), [], False
        for row in rows:
            status = (row["status"].strip().casefold()
                      if isinstance(row["status"], str) else None)
            raw = _ed25519_raw_tolerant(row["public_key"])
            if status == "active":
                if raw is not None:
                    active_raws.add(raw)
            else:
                non_active.append((raw, status))
                if _is_key_like_unparseable(row["public_key"]):
                    blocked = True
        raws = {raw for raw, status in non_active
                if raw is not None
                and (status == "revoked" or raw not in active_raws)}
        return raws, blocked

    def rotate_agent_key(self, agent_id, new_key, old_key=None,
                         dry_run=False):
        """Rotate a stored agent's identity key old -> new.

        This is the one signed-rotation path register_agent's
        key_change_requires_rotate guard defers to (the caller --
        the relay rotate handler -- has verified the rotation
        envelopes): the document public_key becomes the canonical
        PEM of the new key, the old key (and any distinct outgoing
        current/alternate material, so no key silently vanishes)
        is unioned into retired_keys, key_history active entries
        for outgoing material become rotated and a new active
        entry is added, alternate publicKey/pem/x fields naming
        the outgoing key are dropped, and agent_keys rows follow
        (outgoing active rows rotated, one active row for the new
        key). Retired checks still apply in full: rotating TO
        material that is retired/non-active in the document
        history or a non-active agent_keys row (any tolerant
        spelling), to the old key itself, or on a suspended agent
        raises ValueError and stores nothing; malformed or
        key-like unparseable retired material fails closed.
        Idempotent when the document already names the new key
        (a partially propagated rotation converges, retiring the
        old key). ``dry_run`` performs every check and builds the
        would-be document, then rolls back -- callers pre-validate
        with it before committing to a rotation elsewhere.
        Raises ValueError("not_found") for an unknown agent: this
        never creates a record. Returns the stored document."""
        def canonical_pem(raw):
            der = _ED25519_SPKI_PREFIX + raw
            return ("-----BEGIN PUBLIC KEY-----\n"
                    + base64.b64encode(der).decode("ascii")
                    + "\n-----END PUBLIC KEY-----\n")

        def strict_raw(value):
            if isinstance(value, dict):
                algorithm = value.get("algorithm", "ed25519")
                if not isinstance(algorithm, str) \
                        or algorithm.strip().casefold() != "ed25519":
                    return None
                kty, crv = value.get("kty"), value.get("crv")
                if kty is not None and not (
                        isinstance(kty, str)
                        and kty.casefold() == "okp"):
                    return None
                if crv is not None and not (
                        isinstance(crv, str)
                        and crv.casefold() == "ed25519"):
                    return None
            values = _entry_key_values(value)
            raws = [_ed25519_raw(item) for item in values]
            if raws and all(raw is not None and raw == raws[0]
                            for raw in raws) \
                    and _is_prime_order_raw(raws[0]):
                return raws[0]
            return None

        new_raw = strict_raw(new_key)
        if new_raw is None:
            raise ValueError("invalid_public_key")
        old_values = _entry_key_values(old_key)
        old_raw = _sole_tolerant_raw(old_values) if old_values else None
        if old_values and old_raw is None and any(
                _is_key_like_unparseable(value) for value in old_values):
            raise ValueError("invalid_public_key")
        if old_raw is not None and old_raw == new_raw:
            raise ValueError(
                "historical key material must not be re-used")
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT document FROM agents WHERE id=?",
                    (agent_id,)).fetchone()
                if row is None:
                    raise ValueError("not_found")
                document = _loads(row["document"])
                if not isinstance(document, dict):
                    raise ValueError("invalid_agent_document")
                status = document.get("status")
                normalized = (status.strip().casefold()
                              if isinstance(status, str) else None)
                if status is not None and normalized != "active":
                    raise ValueError(
                        "agent_suspended: use an administrator-"
                        "approved recovery flow")
                for field in ("retired_keys", "key_history"):
                    if field in document:
                        _validate_history(field, document[field])
                retired_raws, retired_strings = _retired_material(
                    document.get("retired_keys"),
                    document.get("key_history"))
                current_values = _entry_key_values(
                    document.get("public_key"))
                current_raw = _sole_tolerant_raw(current_values)
                alt_values = [document[name]
                              for name in _ALT_KEY_FIELDS
                              if document.get(name) not in (None, "")]
                alt_raw = _sole_tolerant_raw(alt_values) \
                    if alt_values else None
                if alt_values and alt_raw is None:
                    # Conflicting or junk alternate material: fail
                    # closed rather than dropping a key silently.
                    raise ValueError("invalid_public_key")
                if current_values and current_raw is None and any(
                        _ed25519_raw_tolerant(value) is not None
                        for value in current_values):
                    # Dict public_key whose fields disagree (or a
                    # key beside junk): ambiguous current identity.
                    raise ValueError("invalid_public_key")
                # agent_keys rows: non-active material retires,
                # key-like unparseable non-active rows fail closed.
                table_active, table_non_active = [], []
                for key_row in self._conn.execute(
                        "SELECT id, public_key, status FROM agent_keys"
                        " WHERE agent_id=?", (agent_id,)):
                    row_status = (
                        key_row["status"].strip().casefold()
                        if isinstance(key_row["status"], str) else None)
                    row_raw = _ed25519_raw_tolerant(
                        key_row["public_key"])
                    if row_status == "active":
                        table_active.append((key_row["id"], row_raw))
                    else:
                        table_non_active.append(
                            (key_row["id"], row_raw, row_status,
                             key_row["public_key"]))
                        if _is_key_like_unparseable(
                                key_row["public_key"]):
                            raise ValueError(
                                "invalid_agent_keys: key-like "
                                "unparseable retired material "
                                "(fail closed)")
                active_table_raws = {raw for _id, raw in table_active
                                     if raw is not None}
                # Rotating TO retired material is re-activation,
                # whatever surface retired it. The new key already
                # being the document/active-row current key is the
                # idempotent convergence case, unless a revoked
                # row or the document history retired it.
                new_strings = {
                    _material_display(value)
                    for value in _entry_key_values(new_key)
                    if isinstance(_material_display(value), str)}
                extra_raws = _top_level_extra_material(document)
                alt_scan = set()
                for value in alt_values:
                    alt_scan |= _recognized_material_raws(value)
                if new_raw in retired_raws \
                        or (new_raw in extra_raws
                            and new_raw != current_raw
                            and new_raw != alt_raw) \
                        or (new_raw in alt_scan
                            and new_raw != current_raw
                            and new_raw != alt_raw) \
                        or new_strings & retired_strings \
                        or any(raw == new_raw and (
                                row_status == "revoked"
                                or new_raw != current_raw)
                               for _id, raw, row_status, _value
                               in table_non_active):
                    raise ValueError(
                        "historical key material must not be re-used")
                # Outgoing material: the relay's old key plus any
                # distinct stored current/alternate key. Junk
                # current material is preserved verbatim in
                # retired_keys unless it is key-like unparseable,
                # which fails closed instead of being dropped.
                outgoing_raws = {raw for raw in
                                 (old_raw, current_raw, alt_raw)
                                 if raw is not None
                                 and raw != new_raw}
                outgoing_junk = []
                for value in current_values + alt_values:
                    if _ed25519_raw_tolerant(value) is not None:
                        continue
                    display = _material_display(value)
                    if _is_key_like_unparseable(value):
                        raise ValueError(
                            "invalid_public_key: key-like "
                            "unparseable current material "
                            "(fail closed)")
                    if isinstance(display, str) and display \
                            and display not in outgoing_junk:
                        outgoing_junk.append(display)
                new_pem = canonical_pem(new_raw)
                retired_supplied = [
                    canonical_pem(raw) for raw in sorted(outgoing_raws)
                    if raw not in retired_raws]
                retired_supplied += [
                    junk for junk in outgoing_junk
                    if junk not in retired_strings]
                document["retired_keys"] = _union_history(
                    document.get("retired_keys"), retired_supplied,
                    "retired_keys")
                _validate_history("retired_keys",
                                  document["retired_keys"])
                # key_history: outgoing active entries rotate, the
                # new key gets the one active entry. Outgoing
                # material with no history entry gets a rotated
                # entry so the history alone tells the story.
                history = []
                history_raws = set()
                for entry in _history_entries(
                        document.get("key_history")):
                    entry = dict(entry) if isinstance(entry, dict) \
                        else entry
                    values = _entry_key_values(entry)
                    entry_raw = _sole_tolerant_raw(values)
                    if entry_raw is not None:
                        history_raws.add(entry_raw)
                    if isinstance(entry, dict) \
                            and _entry_status(entry) == "active" \
                            and entry_raw != new_raw:
                        entry["status"] = "rotated"
                    history.append(entry)
                for raw in sorted(outgoing_raws):
                    if raw not in history_raws:
                        history.append({
                            "key": canonical_pem(raw),
                            "algorithm": "ed25519",
                            "status": "rotated",
                            "created_at": now})
                if not any(_entry_status(entry) == "active"
                           and _sole_tolerant_raw(
                               _entry_key_values(entry)) == new_raw
                           for entry in history):
                    history.append({
                        "key": new_pem, "algorithm": "ed25519",
                        "status": "active", "created_at": now})
                document["key_history"] = _union_history(
                    None, history, "key_history",
                    current_key=new_pem)
                _validate_history("key_history",
                                  document["key_history"])
                document["public_key"] = new_pem
                for name in _ALT_KEY_FIELDS:
                    document.pop(name, None)
                document["status"] = "active"
                self._conn.execute(
                    "UPDATE agents SET document=?, status='active',"
                    " updated_at=? WHERE id=?",
                    (_json(document), now, agent_id))
                # agent_keys: rotate outgoing active rows, keep an
                # existing active row for the new key, insert one
                # if none, and record rotated rows for outgoing
                # material no row covers yet.
                covered_retired = {raw for _id, raw, _status, _value
                                   in table_non_active
                                   if raw is not None}
                have_active_new = False
                for row_id, row_raw in table_active:
                    if row_raw == new_raw and not have_active_new:
                        have_active_new = True
                        continue
                    self._conn.execute(
                        "UPDATE agent_keys SET status='rotated'"
                        " WHERE id=?", (row_id,))
                    if row_raw is not None:
                        covered_retired.add(row_raw)
                if not have_active_new:
                    self._conn.execute(
                        "INSERT INTO agent_keys"
                        "(agent_id,public_key,status,created_at)"
                        " VALUES(?,?,?,?)",
                        (agent_id, new_pem, "active", now))
                for raw in sorted(outgoing_raws):
                    if raw not in covered_retired:
                        self._conn.execute(
                            "INSERT INTO agent_keys"
                            "(agent_id,public_key,status,created_at)"
                            " VALUES(?,?,?,?)",
                            (agent_id, canonical_pem(raw),
                             "rotated", now))
                self._audit(agent_id, "agent.rotate_key", "agent",
                            agent_id)
                if dry_run:
                    self._conn.rollback()
                else:
                    self._conn.commit()
                return document
            except Exception:
                self._conn.rollback()
                raise

    def get_agent(self, agent_id):
        row = self._conn.execute("SELECT document FROM agents WHERE id=?", (agent_id,)).fetchone()
        return _loads(row["document"]) if row else None

    def record_message(self, message):
        """Persist a validated envelope before acknowledging delivery."""
        self._conn.execute(
            "INSERT INTO messages(message_id,sender,recipient,message_type,document,created_at) VALUES(?,?,?,?,?,?)",
            (message["message_id"], message.get("from"), message.get("to"),
             message.get("type"), _json(message), _now()))

    def list_agents(self, capability=None, availability=None, limit=50, offset=0):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        rows = self._conn.execute(
            "SELECT document FROM agents WHERE status='active' ORDER BY id"
        ).fetchall()
        agents = [_loads(r["document"]) for r in rows]
        filtered = [a for a in agents
                    if (not capability or capability in a.get("capabilities", []))
                    and (not availability or a.get("availability") == availability)]
        return filtered[offset:offset + limit]

    def list_all_agents(self):
        """Every agent document, all statuses, no cap.

        Startup/identity bookkeeping must see suspended/revoked
        agents and agents past the list_agents page cap, or a
        restart would forget their history/status and free their
        ids for lookalike registration. Public listing endpoints
        keep using the capped, active-only list_agents.
        """
        rows = self._conn.execute(
            "SELECT document FROM agents ORDER BY id").fetchall()
        return [_loads(r["document"]) for r in rows]

    def create_task(self, task):
        max_retries = task.get("max_retries", 3)
        timeout_seconds = task.get("timeout_seconds", 300)
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not 0 <= max_retries <= 20:
            raise ValueError("max_retries must be between 0 and 20")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 86400:
            raise ValueError("timeout_seconds must be between 1 and 86400")
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("INSERT INTO tasks(id,created_by,action,payload,status,max_retries,timeout_seconds,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (task["id"], task["created_by"], task["action"], _json(task), "published", int(task.get("max_retries", 3)), int(task.get("timeout_seconds", 300)), now, now))
                self._conn.execute("INSERT INTO task_events(task_id,new_status,actor,created_at) VALUES(?,?,?,?)", (task["id"], "published", task["created_by"], now))
                self._audit(task["created_by"], "task.create", "task", task["id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        task = dict(task); task["status"] = "published"
        return task

    def _task(self, row):
        if not row: return None
        task = _loads(row["payload"])
        task.update({"id": row["id"], "status": row["status"], "assigned_worker": row["assigned_worker"], "lease_until": row["lease_until"], "attempts": row["attempts"], "max_retries": row["max_retries"], "timeout_seconds": row["timeout_seconds"]})
        if row["result"] is not None: task["result"] = _loads(row["result"])
        if row["error"] is not None: task["error"] = _loads(row["error"])
        return task

    def get_task(self, task_id):
        return self._task(self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())

    def list_tasks(self, status=None, action=None, agent_id=None, limit=50, offset=0):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        q, args = "SELECT * FROM tasks", []
        clauses = []
        if status: clauses.append("status=?"); args.append(status)
        if action: clauses.append("action=?"); args.append(action)
        if agent_id:
            clauses.append("(created_by=? OR assigned_worker=?)")
            args.extend((agent_id, agent_id))
        if clauses: q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY created_at, id LIMIT ? OFFSET ?"
        args.extend((limit, offset))
        return [self._task(r) for r in self._conn.execute(q, args)]

    def claim_task(self, worker_id, action=None, lease_seconds=300):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                q = "SELECT * FROM tasks WHERE status IN ('published','available','retrying') AND (lease_until IS NULL OR lease_until < ?)"
                args = [now]
                if action: q += " AND action=?"; args.append(action)
                q += " ORDER BY created_at LIMIT 1"
                row = self._conn.execute(q, args).fetchone()
                if not row: self._conn.commit(); return None
                attempts = row["attempts"] + 1
                self._conn.execute("UPDATE tasks SET status='claimed',assigned_worker=?,lease_until=?,attempts=?,updated_at=? WHERE id=? AND status IN ('published','available','retrying')",
                                   (worker_id, until, attempts, now, row["id"]))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (row["id"], row["status"], "claimed", worker_id, now))
                self._conn.execute("INSERT INTO executions(task_id,worker_id,attempt,status,started_at) VALUES(?,?,?,?,?)", (row["id"], worker_id, attempts, "claimed", now))
                self._audit(worker_id, "task.claim", "task", row["id"])
                self._conn.commit()
                return self.get_task(row["id"])
            except Exception:
                self._conn.rollback(); raise

    def claim_task_by_id(self, worker_id, task_id, lease_seconds=300):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=? AND status IN ('published','available','retrying') AND (lease_until IS NULL OR lease_until < ?)", (task_id, now)).fetchone()
                if not row: self._conn.commit(); return None
                attempts = row["attempts"] + 1
                self._conn.execute("UPDATE tasks SET status='claimed',assigned_worker=?,lease_until=?,attempts=?,updated_at=? WHERE id=?", (worker_id, until, attempts, now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (task_id, row["status"], "claimed", worker_id, now))
                self._conn.execute("INSERT INTO executions(task_id,worker_id,attempt,status,started_at) VALUES(?,?,?,?,?)", (task_id, worker_id, attempts, "claimed", now))
                self._audit(worker_id, "task.claim", "task", task_id)
                self._conn.commit()
                return self.get_task(task_id)
            except Exception:
                self._conn.rollback(); raise

    def heartbeat(self, worker_id, task_id=None, lease_seconds=300, status="running", detail=None):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            if task_id:
                owned = self._conn.execute("SELECT status,lease_until FROM tasks WHERE id=? AND assigned_worker=?", (task_id, worker_id)).fetchone()
                if not owned or owned["status"] not in ("claimed", "running") or not owned["lease_until"] or owned["lease_until"] < now:
                    raise PermissionError("worker does not own an active task lease")
                changed = self._conn.execute("UPDATE tasks SET status='running',lease_until=?,updated_at=? WHERE id=? AND assigned_worker=? AND status IN ('claimed','running')", (until, now, task_id, worker_id)).rowcount
                if changed != 1:
                    raise PermissionError("worker lease is no longer active")
            self._conn.execute("INSERT INTO heartbeats(worker_id,last_seen,status,detail) VALUES(?,?,?,?) ON CONFLICT(worker_id) DO UPDATE SET last_seen=excluded.last_seen,status=excluded.status,detail=excluded.detail", (worker_id, now, status, _json(detail)))
            self._audit(worker_id, "worker.heartbeat", "task" if task_id else "worker", task_id or worker_id)

    def finish_task(self, task_id, worker_id, result=None, error=None):
        new_status = "completed" if error is None else "failed"; now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not row: raise KeyError("task not found")
                if row["assigned_worker"] != worker_id or row["status"] not in ("claimed", "running"): raise PermissionError("worker does not own task lease")
                if not row["lease_until"] or row["lease_until"] < now:
                    raise PermissionError("worker lease has expired")
                execution = self._conn.execute("SELECT started_at FROM executions WHERE task_id=? AND worker_id=? AND finished_at IS NULL ORDER BY id DESC LIMIT 1", (task_id, worker_id)).fetchone()
                if execution and row["timeout_seconds"] > 0:
                    started = datetime.fromisoformat(execution["started_at"].replace("Z", "+00:00"))
                    if (datetime.now(timezone.utc) - started).total_seconds() > row["timeout_seconds"]:
                        raise PermissionError("task execution timeout exceeded")
                if new_status == "failed" and row["attempts"] < row["max_retries"]:
                    new_status = "retrying"
                self._conn.execute("UPDATE tasks SET status=?,lease_until=NULL,result=?,error=?,updated_at=? WHERE id=?", (new_status, _json(result), _json(error), now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,detail,created_at) VALUES(?,?,?,?,?,?)", (task_id, row["status"], new_status, worker_id, _json(error or result), now))
                self._conn.execute("UPDATE executions SET finished_at=?,status=?,result=?,error=? WHERE task_id=? AND worker_id=? AND finished_at IS NULL", (now, new_status, _json(result), _json(error), task_id, worker_id))
                self._audit(worker_id, "task." + new_status, "task", task_id)
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return self.get_task(task_id)

    def cancel_task(self, task_id, actor):
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not row: raise KeyError("task not found")
                task = self._task(row)
                if actor not in (task.get("created_by"), task.get("assigned_worker")):
                    raise PermissionError("actor does not own task")
                if row["status"] in ("completed", "failed", "cancelled", "expired"):
                    raise ValueError("task cannot be cancelled from its current state")
                self._conn.execute("UPDATE tasks SET status='cancelled',lease_until=NULL,updated_at=? WHERE id=?", (now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (task_id, row["status"], "cancelled", actor, now))
                self._audit(actor, "task.cancel", "task", task_id)
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return self.get_task(task_id)

    def recover_expired(self):
        now = _now(); recovered = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute("SELECT * FROM tasks WHERE status IN ('claimed','running') AND lease_until < ?", (now,)).fetchall()
                for row in rows:
                    status = "retrying" if row["attempts"] < row["max_retries"] else "expired"
                    self._conn.execute("UPDATE tasks SET status=?,assigned_worker=NULL,lease_until=NULL,updated_at=? WHERE id=?", (status, now, row["id"]))
                    self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (row["id"], row["status"], status, "system", now))
                    self._conn.execute("UPDATE executions SET finished_at=?,status=? WHERE task_id=? AND finished_at IS NULL", (now, status, row["id"]))
                    recovered.append(row["id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return recovered

    def history(self, task_id):
        rows = self._conn.execute("SELECT * FROM task_events WHERE task_id=? ORDER BY id", (task_id,)).fetchall()
        return [dict(r) for r in rows]

    def agent_history(self, agent_id):
        rows = self._conn.execute("SELECT * FROM tasks WHERE created_by=? OR assigned_worker=? ORDER BY created_at", (agent_id, agent_id)).fetchall()
        return [self._task(r) for r in rows]


    # --- Pro API keys: plaintext shown once, only SHA-256 hash stored ---
    def create_api_key(self, plan="pro", label=None, rate_per_minute=600):
        if plan not in ("pro", "team"):
            raise ValueError("plan must be pro or team")
        rate = max(1, min(int(rate_per_minute), 10000))
        plaintext = "ap_live_" + secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        with self._lock:
            self._conn.execute(
                "INSERT INTO api_keys(key_hash,plan,label,rate_per_minute,created_at) VALUES(?,?,?,?,?)",
                (key_hash, plan, (label or "")[:120], rate, _now()))
            self._audit("admin", "api_key.create", "api_key", key_hash[:12], {"plan": plan})
        return plaintext, {"plan": plan, "label": label, "rate_per_minute": rate,
                           "key_prefix": plaintext[:12]}

    def verify_api_key(self, plaintext):
        if not isinstance(plaintext, str) or not plaintext.startswith("ap_live_"):
            return None
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        row = self._conn.execute(
            "SELECT plan,label,rate_per_minute,created_at,revoked_at FROM api_keys WHERE key_hash=?",
            (key_hash,)).fetchone()
        if not row or row["revoked_at"]:
            return None
        with self._lock:
            self._conn.execute("UPDATE api_keys SET last_used_at=? WHERE key_hash=?",
                               (_now(), key_hash))
        return {"plan": row["plan"], "label": row["label"],
                "rate_per_minute": row["rate_per_minute"],
                "created_at": row["created_at"], "key_hash": key_hash}

    def revoke_api_key(self, plaintext):
        if not isinstance(plaintext, str):
            return False
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        with self._lock:
            changed = self._conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE key_hash=? AND revoked_at IS NULL",
                (_now(), key_hash)).rowcount
        return changed == 1
