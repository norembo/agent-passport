#!/usr/bin/env python3
"""VELORA Agent Passport + reputacija. Be išorinių priklausomybių.

Pasas = agento tapatybė. Ledger = append-only, hash-chain žurnalas
patikrintų užduočių rezultatų. Reputacija skaičiuojama tik iš ledger
įrašų — pažadai ir savęs vertinimas balų neduoda.
"""
import hashlib, json, math, re, uuid
from datetime import datetime, timezone

PASSPORT_VERSION = "1.0"
TRUST_LEVELS = ("unverified", "verified", "trusted")
# Legacy static weights, kept only as documented reference values.
# Since audit remediation 2026-12-21 verifier weight is calculated
# dynamically from the verifier's own verified-work history (see
# dynamic_verifier_weights); a self-declared passport trust_level no
# longer grants weight. Registry operators may designate bootstrap
# anchors via operator-authorized bootstrap_weights (F-04).
VERIFIER_WEIGHT = {"unverified": 0.25, "verified": 0.6, "trusted": 1.0}
VERIFIER_WEIGHT_FLOOR = 0.25
OUTCOMES = ("verified", "failed", "verification_rejected")
HALF_LIFE_DAYS = 180.0
GENESIS_PREV_HASH = "0" * 64
AGENT_ID_RE = re.compile(r"agent\.[a-z0-9_-]+")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


MAX_SAFE_INTEGER = 9007199254740991  # 2**53 - 1


def _canonical_number(value):
    """AP-CJSON-1 number formatting (docs/CANONICAL_JSON.md).

    Integral values within the JS safe-integer range serialize as
    integers (1 and 1.0 both -> "1", -0.0 -> "0"): JSON parsers in
    JavaScript cannot distinguish them, so the spec must not either.
    Historical ledger floats are non-integral (0.68..0.95), so this
    normalization does not change any historical entry hash.
    Other finite floats use shortest round-trip digits, fixed notation
    for decimal exponent in [-4, 16), else scientific d[.ddd]e±XX.
    """
    if isinstance(value, bool):
        raise ValueError("canonical: bool is not a number")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("canonical: integer outside safe range")
        return str(value)
    if not math.isfinite(value):
        raise ValueError("canonical: non-finite number")
    if value == int(value):
        # Integral floats outside the safe range are rejected too
        # (F-03): JSON text like 9007199254740993 parses to an exact
        # int here but to a rounded float in JS; both must reject
        # rather than hash different values. 1e21 / 1e20 likewise.
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("canonical: integer outside safe range")
        return str(int(value))  # also normalizes -0.0 -> "0"
    # Shortest round-trip digits via repr(), reformatted per spec.
    text = repr(value).lower()
    sign = ""
    if text.startswith("-"):
        sign, text = "-", text[1:]
    if "e" in text:
        mantissa, exp_text = text.split("e")
        exponent = int(exp_text)
    else:
        mantissa, exponent = text, None
    if "." in mantissa:
        int_part, frac_part = mantissa.split(".")
    else:
        int_part, frac_part = mantissa, ""
    if exponent is None:
        if int_part.strip("0"):
            exponent = len(int_part) - 1
            digits = (int_part + frac_part).lstrip("0")
        else:
            leading = len(frac_part) - len(frac_part.lstrip("0"))
            exponent = -(leading + 1)
            digits = frac_part.lstrip("0")
    else:
        digits = (int_part + frac_part).lstrip("0")
    digits = digits.rstrip("0") or "0"
    if -4 <= exponent < 16:
        if exponent >= len(digits) - 1:
            return sign + digits + "0" * (exponent - len(digits) + 1) + ".0"
        if exponent >= 0:
            return sign + digits[:exponent + 1] + "." + digits[exponent + 1:]
        return sign + "0." + "0" * (-exponent - 1) + digits
    mantissa_out = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
    return f"{sign}{mantissa_out}e{exponent:+03d}"


def _canonical_string(value):
    out = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("canonical: lone surrogate in string")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical(obj):
    """AP-CJSON-1 canonical JSON (docs/CANONICAL_JSON.md): keys sorted
    by Unicode code point, no whitespace, UTF-8, spec number/string
    rules. Identical output in passport.ts; shared vectors in
    passport/canonical_vectors.json. Rejects non-JSON values,
    non-string keys, non-finite numbers, unsafe integers and lone
    surrogates instead of silently diverging across languages."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, str):
        return _canonical_string(obj)
    if isinstance(obj, (int, float)):
        return _canonical_number(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical(v) for v in obj) + "]"
    if isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise ValueError("canonical: object keys must be strings")
        return "{" + ",".join(
            _canonical_string(k) + ":" + canonical(obj[k])
            for k in sorted(obj)) + "}"
    raise ValueError(f"canonical: unsupported type {type(obj).__name__}")


def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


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
    if not p.get("agent_id") or not AGENT_ID_RE.fullmatch(str(p["agent_id"])):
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
    if pk.get("algorithm") not in ("none", "hmac-sha256", "ed25519"):
        errors.append("public_key.algorithm: none|hmac-sha256|ed25519")
    if pk.get("algorithm") not in (None, "none") and not pk.get("key"):
        errors.append("public_key.key privalomas, kai algorithm != none")
    if p.get("trust_level") not in TRUST_LEVELS:
        errors.append(f"trust_level turi būti vienas iš {TRUST_LEVELS}")
    if p.get("status") not in ("active", "pending", "suspended"):
        errors.append("status: active|pending|suspended")
    history = p.get("key_history", [])
    if not isinstance(history, list):
        errors.append("key_history turi būti sąrašas")
    else:
        active = [k for k in history if isinstance(k, dict) and k.get("status") == "active"]
        for key in history:
            if not isinstance(key, dict) or not key.get("key_id") or not key.get("key"):
                errors.append("key_history įrašas turi turėti key_id ir key")
            elif key.get("status") not in ("active", "rotated", "revoked"):
                errors.append("key_history status: active|rotated|revoked")
        if pk.get("algorithm") != "none" and history and len(active) != 1:
            errors.append("key_history turi turėti tik vieną active raktą")
        if active and active[0].get("key") != pk.get("key"):
            errors.append("public_key turi sutapti su active key_history raktu")
    return errors


def promoted_trust_level(entries, agent_id, passports=None, now=None,
                         bootstrap_weights=None,
                         bootstrap_authorization=None,
                         trusted_operator_public_keys=None):
    """Calculate trust promotion from verified work, never from self-claims.

    Verified: 3 verified tasks, score >= 65, confidence >= .4, two verifiers.
    Trusted: 10 verified tasks, score >= 80, confidence >= .7, three verifiers.
    """
    passports = passports or {}
    rep = reputation(entries, agent_id, passports, now=now,
                     bootstrap_weights=bootstrap_weights,
                     bootstrap_authorization=bootstrap_authorization,
                     trusted_operator_public_keys=
                     trusted_operator_public_keys)
    collusion = analyze_collusion(entries)
    verified = [e for e in entries if e.get("type") == "task_outcome"
                and e.get("worker") == agent_id and e.get("outcome") == "verified"
                and not _same_collusion_cluster(agent_id, e.get("verifier"),
                                                collusion)]
    verifiers = {e.get("verifier") for e in verified if e.get("verifier")}
    if len(verified) >= 10 and len(verifiers) >= 3 and rep["score"] >= 80 and rep["confidence"] >= .7:
        return "trusted"
    if len(verified) >= 3 and len(verifiers) >= 2 and rep["score"] >= 65 and rep["confidence"] >= .4:
        return "verified"
    return "unverified"


def rotate_passport_key(passport, key_id, public_key, created_at=None):
    """Rotate the passport key while retaining old keys for audit verification."""
    if not key_id or not public_key:
        raise ValueError("key_id and public_key are required")
    history = list(passport.get("key_history", []))
    current = passport.get("public_key") or {}
    if current.get("key") and not any(k.get("key") == current.get("key") for k in history):
        history.append({"key_id": "legacy", "algorithm": current.get("algorithm", "ed25519"),
                        "key": current["key"], "status": "rotated", "created_at": passport.get("created_at", _now())})
    for key in history:
        if key.get("status") == "active":
            key["status"] = "rotated"
    history.append({"key_id": key_id, "algorithm": "ed25519", "key": public_key,
                    "status": "active", "created_at": created_at or _now()})
    passport["key_history"] = history
    passport["public_key"] = {"algorithm": "ed25519", "key": public_key}
    errors = validate_passport(passport)
    if errors:
        raise ValueError("; ".join(errors))
    return passport


def revoke_passport_key(passport, key_id, revoked_at=None):
    history = passport.get("key_history", [])
    found = False
    for key in history:
        if key.get("key_id") == key_id:
            key["status"] = "revoked"
            key["revoked_at"] = revoked_at or _now()
            found = True
    if not found:
        raise ValueError("key_id not found")
    active = [k for k in history if k.get("status") == "active"]
    if not active:
        passport["public_key"] = {"algorithm": "none", "key": None}
    return passport


def passport_key(passport, key_id=None, historical=False):
    """Return an active key, or a historical key only when explicitly asked."""
    history = passport.get("key_history", [])
    if key_id:
        for key in history:
            if key.get("key_id") == key_id and (historical or key.get("status") == "active"):
                return key.get("key")
        return None
    return (passport.get("public_key") or {}).get("key")



# ------------------------------------------------------- verifier auth
def sign_verify_message(msg, private_key_pem):
    """Sign a VAP result.verify message with the verifier's Ed25519 key.
    Signature covers canonical JSON of the message without `signature`."""
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("verifier key must be Ed25519")
    signed = dict(msg)
    signed.pop("signature", None)
    signed["signature"] = {"algorithm": "ed25519", "value": base64.b64encode(
        key.sign(canonical(signed).encode("utf-8"))).decode()}
    return signed


def _load_ed25519_public(key_value):
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if isinstance(key_value, bytes):
        raw = key_value
    elif isinstance(key_value, str) and "BEGIN PUBLIC KEY" in key_value:
        raw = key_value.encode()
    elif isinstance(key_value, str):
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(key_value, validate=True))
    else:
        raise ValueError("unsupported public key format")
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key is not Ed25519")
    return key


def verify_verifier_signature(msg, passports, revoked_agents=None):
    """Authenticate msg['from'] against its registered passport.

    Fail-closed: unknown verifier, non-active passport, missing/non-
    Ed25519/revoked key, wrong algorithm, or bad signature all raise.
    Returns the verifier agent_id on success."""
    import base64
    verifier = msg.get("from")
    if not verifier or not AGENT_ID_RE.fullmatch(str(verifier)):
        raise ValueError("verifier authentication: invalid verifier id")
    if revoked_agents and verifier in revoked_agents:
        raise ValueError("verifier authentication: verifier passport revoked")
    passport = (passports or {}).get(verifier)
    if not passport:
        raise ValueError("verifier authentication: verifier not registered")
    if passport.get("agent_id") not in (None, verifier):
        raise ValueError("verifier authentication: passport id mismatch")
    if passport.get("status", "active") != "active":
        raise ValueError("verifier authentication: verifier passport not active")
    pk = passport.get("public_key") or {}
    if pk.get("algorithm") != "ed25519" or not pk.get("key"):
        raise ValueError("verifier authentication: no registered Ed25519 key")
    history = passport.get("key_history") or []
    if history:
        active = [k for k in history if isinstance(k, dict)
                  and k.get("status") == "active" and k.get("key") == pk.get("key")]
        if len(active) != 1:
            raise ValueError("verifier authentication: key not active in key_history")
    sig = msg.get("signature") or {}
    if sig.get("algorithm") != "ed25519" or not sig.get("value"):
        raise ValueError("verifier authentication: missing Ed25519 signature")
    body = {k: v for k, v in msg.items() if k != "signature"}
    try:
        _load_ed25519_public(pk["key"]).verify(
            base64.b64decode(sig["value"], validate=True),
            canonical(body).encode("utf-8"))
    except Exception as exc:
        raise ValueError("verifier authentication: invalid signature") from exc
    return verifier


# ------------------------------------------------- operator authorization
# F-02/F-04 (remediation v2): privileged direct ledger writes and
# bootstrap weights require a signed, scoped, expiring authorization
# from a registry operator whose public key is explicitly trusted by
# the caller/ledger configuration. An agent cannot self-authorize:
# it would need the operator's Ed25519 private key.
OPERATOR_SCOPES = ("ledger.append_outcome", "ledger.append_key_event",
                   "ledger.slash_verifier", "ledger.open_dispute",
                   "ledger.resolve_dispute", "ledger.freeze_agent",
                   "bootstrap_weights")


def sign_operator_authorization(private_key_pem, operator_id, scope,
                                subject=None, issued_at=None,
                                expires_at=None):
    """Operator signs a scoped authorization. `subject` binds the exact
    operation (e.g. the full append_outcome_subject payload, or the exact
    bootstrap_weights map); a mismatched subject is rejected."""
    import base64
    from datetime import timedelta
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if scope not in OPERATOR_SCOPES:
        raise ValueError(f"operator authorization: unknown scope {scope}")
    if not operator_id or not isinstance(operator_id, str):
        raise ValueError("operator authorization: operator_id required")
    issued = issued_at or _now()
    if expires_at is None:
        expires_at = (_parse_ts(issued) + timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    auth = {"type": "operator.authorization", "operator": operator_id,
            "scope": scope, "subject": subject,
            "issued_at": issued, "expires_at": expires_at}
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("operator key must be Ed25519")
    auth["signature"] = {"algorithm": "ed25519", "value": base64.b64encode(
        key.sign(canonical(auth).encode("utf-8"))).decode()}
    return auth


def sign_bootstrap_authorization(private_key_pem, operator_id,
                                 bootstrap_weights, issued_at=None,
                                 expires_at=None):
    """Sign authorization for one exact bootstrap_weights map (F-04)."""
    return sign_operator_authorization(
        private_key_pem, operator_id, "bootstrap_weights",
        subject={"bootstrap_weights": dict(bootstrap_weights)},
        issued_at=issued_at, expires_at=expires_at)


def verify_operator_authorization(auth, trusted_operator_public_keys,
                                  scope, subject=None, now=None):
    """Fail-closed verification against explicitly trusted operator
    keys {operator_id: PEM-or-base64 Ed25519 public key}. Returns the
    operator_id. Missing/untrusted/expired/wrong-scope/wrong-subject
    or forged authorizations all raise."""
    import base64
    if not isinstance(auth, dict) or auth.get("type") != "operator.authorization":
        raise ValueError("operator authorization: missing or malformed")
    operator = auth.get("operator")
    trusted = trusted_operator_public_keys or {}
    if not operator or operator not in trusted:
        raise ValueError("operator authorization: operator not trusted")
    if auth.get("scope") != scope:
        raise ValueError("operator authorization: scope mismatch")
    if subject is not None and canonical(auth.get("subject")) != canonical(subject):
        raise ValueError("operator authorization: subject mismatch")
    try:
        issued = _parse_ts(auth["issued_at"])
        expires = _parse_ts(auth["expires_at"])
    except Exception as exc:
        raise ValueError("operator authorization: bad timestamps") from exc
    now_dt = _parse_ts(now) if isinstance(now, str) else (
        now or datetime.now(timezone.utc))
    if issued > now_dt:
        raise ValueError("operator authorization: not yet valid")
    if expires <= now_dt:
        raise ValueError("operator authorization: expired")
    sig = auth.get("signature") or {}
    if sig.get("algorithm") != "ed25519" or not sig.get("value"):
        raise ValueError("operator authorization: missing Ed25519 signature")
    body = {k: v for k, v in auth.items() if k != "signature"}
    try:
        _load_ed25519_public(trusted[operator]).verify(
            base64.b64decode(sig["value"], validate=True),
            canonical(body).encode("utf-8"))
    except Exception as exc:
        raise ValueError("operator authorization: invalid signature") from exc
    return operator


def _authorized_bootstrap_weights(bootstrap_weights, bootstrap_authorization,
                                  trusted_operator_public_keys, now=None):
    """F-04: bootstrap weights are honored only when a trusted registry
    operator signed that exact map. Plain caller-supplied weights are
    rejected, never silently applied or silently ignored."""
    if not bootstrap_weights:
        return {}
    verify_operator_authorization(
        bootstrap_authorization, trusted_operator_public_keys,
        "bootstrap_weights",
        subject={"bootstrap_weights": dict(bootstrap_weights)}, now=now)
    return {a: min(1.0, max(VERIFIER_WEIGHT_FLOOR, float(w)))
            for a, w in bootstrap_weights.items()}

def append_outcome_subject(task_id, worker, verifier, action, outcome,
                           complexity=1, on_time=None, quality=None,
                           evidence=None, timestamp=None):
    """Exact subject an operator must sign for append_outcome (F-02):
    every reputation-affecting / immutable field, with the same
    defaults append_outcome applies, so signer and verifier agree.
    `evidence` is the caller evidence before the operator_authorization
    marker is added to the stored entry."""
    return {"task_id": task_id, "worker": worker, "verifier": verifier,
            "action": action, "outcome": outcome,
            "complexity": complexity, "on_time": on_time,
            "quality": quality, "evidence": dict(evidence or {}),
            "timestamp": timestamp}


# ---------------------------------------------------------------- ledger
class Ledger:
    """Append-only hash-chain žurnalas. Įrašo pakeitimas atgaline data
    sulaužo grandinę ir aptinkamas verify_chain()."""

    def __init__(self, entries=None, operator_public_keys=None,
                 allow_unauthenticated_writes=False):
        """F-02: direct privileged writes (append_outcome etc.) require
        a signed operator authorization verified against
        operator_public_keys {operator_id: Ed25519 public key}.
        allow_unauthenticated_writes=True is an explicit, unsafe
        test/demo-only mode; production code must not set it. The
        authenticated agent path is append_from_vap_verify(), which
        needs no operator authorization (verifier signature instead).
        Reading/verify_chain never requires authorization."""
        self.entries = list(entries or [])
        self.operator_public_keys = dict(operator_public_keys or {})
        self.allow_unauthenticated_writes = bool(
            allow_unauthenticated_writes)

    @classmethod
    def genesis(cls, timestamp=None, operator_public_keys=None,
                allow_unauthenticated_writes=False):
        ledger = cls(operator_public_keys=operator_public_keys,
                     allow_unauthenticated_writes=
                     allow_unauthenticated_writes)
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

    def _require_operator(self, authorization, scope, subject=None):
        if self.allow_unauthenticated_writes:
            return None
        return verify_operator_authorization(
            authorization, self.operator_public_keys, scope,
            subject=subject)

    def append_key_event(self, event_type, agent_id, key_id, new_key_id=None,
                         reason=None, timestamp=None,
                         operator_authorization=None):
        """key.rotate / key.revoke įrašas ledger'yje. Reputacija lieka
        pririšta prie agent_id, ne prie rakto — rotacija jos nenaikina.
        Revoked rakto parašai po revoked_at nebegalioja naujiems veiksmams,
        istoriniai įrašai lieka audituojami."""
        if event_type not in ("key.rotate", "key.revoke"):
            raise ValueError("event_type: key.rotate|key.revoke")
        if not AGENT_ID_RE.fullmatch(agent_id or ""):
            raise ValueError("agent_id formatas: agent.<vardas>")
        if not key_id:
            raise ValueError("key_id privalomas")
        self._require_operator(
            operator_authorization, "ledger.append_key_event",
            {"event_type": event_type, "agent_id": agent_id,
             "key_id": key_id})
        return self._append({
            "type": event_type, "task_id": None, "worker": agent_id,
            "verifier": None, "action": event_type, "outcome": None,
            "complexity": None, "on_time": None, "quality": None,
            "evidence": {"key_id": key_id, "new_key_id": new_key_id,
                         "reason": reason},
        }, timestamp)

    def append_outcome(self, task_id, worker, verifier, action, outcome,
                       complexity=1, on_time=None, quality=None,
                       evidence=None, timestamp=None,
                       operator_authorization=None):
        """Privileged operator (scribe) write — F-02. Requires a signed
        operator authorization for the FULL immutable payload
        (task/worker/verifier/action/outcome/complexity/on_time/
        quality/evidence/timestamp), verified against this ledger's
        trusted operator keys, unless the ledger was explicitly
        created in unsafe test/demo mode. Tampering with any
        reputation-affecting field after signing is rejected.
        Agents must use append_from_vap_verify() instead; there
        is no unauthenticated production path to a task_outcome."""
        evidence = dict(evidence or {})
        operator = self._require_operator(
            operator_authorization, "ledger.append_outcome",
            append_outcome_subject(
                task_id, worker, verifier, action, outcome,
                complexity=complexity, on_time=on_time, quality=quality,
                evidence=evidence, timestamp=timestamp))
        if operator:
            evidence["operator_authorization"] = {
                "operator": operator, "scope": "ledger.append_outcome"}
        return self._append_outcome_validated(
            task_id, worker, verifier, action, outcome, complexity,
            on_time, quality, evidence, timestamp)

    def _append_outcome_validated(self, task_id, worker, verifier, action,
                                  outcome, complexity=1, on_time=None,
                                  quality=None, evidence=None,
                                  timestamp=None):
        """Internal: caller has already authenticated (operator
        authorization above, or verifier Ed25519 signature in
        append_from_vap_verify). Anti-gaming rules live here."""
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome turi būti vienas iš {OUTCOMES}")
        if not AGENT_ID_RE.fullmatch(worker or ""):
            raise ValueError("worker formatas: agent.<vardas>")
        if not AGENT_ID_RE.fullmatch(verifier or ""):
            raise ValueError("verifier formatas: agent.<vardas>")
        if worker == verifier:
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
                               quality=None, timestamp=None, passports=None,
                               revoked_agents=None):
        """VAP result.verify žinutė -> ledger įrašas.
        msg.from = tikrintojas, msg.to = vykdytojas.
        The verifier MUST be authenticated: a valid Ed25519 signature
        by the registered passport key of msg.from is required
        (audit remediation 2026-12-21, CRITICAL). Unsigned or forged
        result.verify messages are rejected, never recorded."""
        if msg.get("protocol") != "VAP" or msg.get("type") != "result.verify":
            raise ValueError("reikia VAP result.verify žinutės")
        verify_verifier_signature(msg, passports, revoked_agents)
        task = msg.get("task") or {}
        if not task.get("id"):
            raise ValueError("result.verify reikia task.id")
        outcome = "verified" if msg.get("verified") is True \
            else "verification_rejected"
        return self._append_outcome_validated(
            task_id=task["id"], worker=msg.get("to"),
            verifier=msg.get("from"), action=task.get("action"),
            outcome=outcome, complexity=complexity, on_time=on_time,
            quality=quality,
            evidence={"vap_message_id": msg.get("message_id"),
                      "reply_to": msg.get("reply_to"),
                      "verifier_signature": "ed25519"},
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
    def from_jsonl(cls, text, operator_public_keys=None,
                   allow_unauthenticated_writes=False):
        return cls([json.loads(line) for line in text.splitlines()
                    if line.strip()],
                   operator_public_keys=operator_public_keys,
                   allow_unauthenticated_writes=
                   allow_unauthenticated_writes)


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
    """Graph-based collusion detection (F-01, remediation v2).

    Directed graph verifier -> worker over verified outcomes.
    Detects, deterministically (all iteration over sorted agents):
    1. reciprocal dominant pairs (legacy rule, kept);
    2. strongly connected components (rings/clusters of any size)
       whose members receive >= share_threshold of their verified
       work from inside the component, each member receiving >=2
       internal verifications and verifying >=1 internal task, with
       >=6 internal verifications total — this catches 3/6-agent
       rings and distributed verification that evades pairwise rules;
    3. beneficiary expansion: agents outside a flagged component who
       receive >=3 verifications and >= share_threshold of their
       verified work from the component join the flagged cluster
       (iterated to a fixed point, overlapping clusters merged).
    Sharing a verifier alone never flags anyone: a legitimate hub
    verifier creates no cycle. Residual limits are documented in
    docs/SECURITY_REMEDIATION_V2.md — this is not complete Sybil
    resistance (identity cost / proof-of-work remains essential)."""
    from collections import Counter
    by_worker, directed, agents = Counter(), Counter(), set()
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("outcome") != "verified":
            continue
        worker, verifier = e.get("worker"), e.get("verifier")
        if not worker or not verifier or worker == verifier:
            continue
        by_worker[worker] += 1
        directed[(worker, verifier)] += 1
        agents.update((worker, verifier))
    ordered = sorted(agents)
    flagged = []
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            a_by_b, b_by_a = directed[(a, b)], directed[(b, a)]
            if a_by_b < min_each or b_by_a < min_each:
                continue
            a_share, b_share = a_by_b / by_worker[a], b_by_a / by_worker[b]
            if a_share >= share_threshold and b_share >= share_threshold:
                flagged.append({"agent_a": a, "agent_b": b,
                    "a_verified_by_b": a_by_b, "b_verified_by_a": b_by_a,
                    "a_share": round(a_share, 4), "b_share": round(b_share, 4)})
    # Strongly connected components (iterative Tarjan, sorted order).
    adjacency = {a: sorted({w for (w, v) in directed if v == a})
                 for a in ordered}
    index_of, low, on_stack, stack, components = {}, {}, set(), [], []
    counter = [0]
    for root in ordered:
        if root in index_of:
            continue
        work = [(root, iter(adjacency[root]))]
        index_of[root] = low[root] = counter[0]; counter[0] += 1
        stack.append(root); on_stack.add(root)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index_of:
                    index_of[nxt] = low[nxt] = counter[0]; counter[0] += 1
                    stack.append(nxt); on_stack.add(nxt)
                    work.append((nxt, iter(adjacency[nxt])))
                    advanced = True
                    break
                elif nxt in on_stack:
                    low[node] = min(low[node], index_of[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index_of[node]:
                comp = []
                while True:
                    member = stack.pop(); on_stack.discard(member)
                    comp.append(member)
                    if member == node:
                        break
                components.append(sorted(comp))
    clusters = []
    for comp in sorted(components):
        if len(comp) < 2:
            continue
        members = set(comp)
        internal = sum(c for (w, v), c in directed.items()
                       if w in members and v in members)
        total = sum(by_worker[a] for a in comp)
        if internal < 6 or not total or internal / total < share_threshold:
            continue
        if any(sum(c for (w, v), c in directed.items()
                   if w == a and v in members) < 2 for a in comp):
            continue
        if any(sum(c for (w, v), c in directed.items()
                   if v == a and w in members) < 1 for a in comp):
            continue
        # Beneficiary expansion to a fixed point.
        expanded = True
        while expanded:
            expanded = False
            for a in ordered:
                if a in members or not by_worker[a]:
                    continue
                from_cluster = sum(c for (w, v), c in directed.items()
                                   if w == a and v in members)
                if from_cluster >= 3 and \
                        from_cluster / by_worker[a] >= share_threshold:
                    members.add(a); expanded = True
        clusters.append(members)
    # Merge overlapping clusters deterministically.
    merged = []
    for cluster in sorted(clusters, key=lambda c: sorted(c)):
        hit = [m for m in merged if m & cluster]
        if hit:
            for m in hit:
                cluster |= m; merged.remove(m)
        merged.append(cluster)
    flagged_clusters = []
    for members in sorted(merged, key=lambda c: sorted(c)):
        internal = sum(c for (w, v), c in directed.items()
                       if w in members and v in members)
        total = sum(by_worker[a] for a in members)
        flagged_clusters.append({
            "agents": sorted(members),
            "internal_verified": internal,
            "total_verified_for_members": total,
            "internal_share": round(internal / total, 4) if total else 0.0})
    flagged_agents = sorted(
        {x for pair in flagged for x in (pair["agent_a"], pair["agent_b"])}
        | {a for c in flagged_clusters for a in c["agents"]})
    return {"flagged_pairs": flagged,
            "flagged_clusters": flagged_clusters,
            "agents": flagged_agents}


def _is_collusive_pair(a, b, analysis):
    pair = tuple(sorted((a or "", b or "")))
    return any((p["agent_a"], p["agent_b"]) == pair
               for p in analysis["flagged_pairs"])


def _same_collusion_cluster(a, b, analysis):
    if not a or not b or a == b:
        return False
    if _is_collusive_pair(a, b, analysis):
        return True
    return any(a in c["agents"] and b in c["agents"]
               for c in analysis.get("flagged_clusters", []))


def _reputation_with_weights(entries, agent_id, weights, now_dt, collusion):
    raw, weighted_events = 0.0, 0.0
    counts = {"verified": 0, "failed": 0, "verification_rejected": 0}
    collusion_adjusted_events = 0
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("worker") != agent_id:
            continue
        if e.get("outcome") not in counts:
            continue
        counts[e["outcome"]] += 1
        weight = weights.get(e.get("verifier"), VERIFIER_WEIGHT_FLOOR)
        if e.get("outcome") == "verified":
            verifier = e.get("verifier")
            entry_ts = _parse_ts(e["timestamp"])
            reciprocal = sum(
                1 for other in entries
                if other.get("type") == "task_outcome"
                and other.get("outcome") == "verified"
                and other.get("worker") == verifier
                and other.get("verifier") == agent_id
                and abs((_parse_ts(other["timestamp"]) - entry_ts).total_seconds()) <= 7 * 86400)
            if reciprocal:
                weight *= 1.0 / (1 + reciprocal)
                collusion_adjusted_events += 1
            if _same_collusion_cluster(agent_id, verifier, collusion):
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
                                if agent_id in (pair["agent_a"], pair["agent_b"])],
            "collusion_clusters": [c for c in
                                   collusion.get("flagged_clusters", [])
                                   if agent_id in c["agents"]],
            "collusion_adjusted_events": collusion_adjusted_events}


def dynamic_verifier_weights(entries, passports=None, now=None,
                             bootstrap_weights=None,
                             bootstrap_authorization=None,
                             trusted_operator_public_keys=None):
    """Verifier weight from the verifier's OWN verified-work history.

    Deterministic bootstrap + fixed-point iteration (no circular code
    dependency): every verifier starts at the 0.25 floor (or an
    operator-authorized bootstrap weight (F-04: signed by a trusted
    registry operator for that exact map, capped at 1.0 — e.g. a
    human owner anchor; never self-assigned or self-declared).
    Progress counts only verifications from outside any flagged
    collusion cluster containing the agent (F-01), so a ring cannot
    gradually promote itself; independent external verifiers can.
    Each iteration recomputes every agent's reputation with current
    weights, then derives new weights:

        progress = sqrt(min(1, verified/10) * min(1, distinct_verifiers/2))
                   * clamp((score - 50) / 15, 0, 1)
        weight   = 0.25 + 0.75 * progress        (floor .. 1.0)

    New agents verifying each other stay near the floor: they have few
    verified tasks and <2 distinct verifiers, so mutual inflation is
    bounded. An agent verified >=10 times by >=2 distinct verifiers
    with score >=65 reaches weight 1.0, so legitimate progression to
    verified/trusted remains possible. Damped iteration (0.5) over a
    sorted agent set converges deterministically."""
    now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
    collusion = analyze_collusion(entries)
    agents = sorted({e.get(k) for e in entries
                     if e.get("type") == "task_outcome"
                     for k in ("worker", "verifier") if e.get(k)}
                    | set((passports or {}).keys())
                    | set((bootstrap_weights or {}).keys()))
    bootstrap = _authorized_bootstrap_weights(
        bootstrap_weights, bootstrap_authorization,
        trusted_operator_public_keys, now=now)
    weights = {a: bootstrap.get(a, VERIFIER_WEIGHT_FLOOR) for a in agents}
    verified_by = {}
    for a in agents:
        mine = [e for e in entries if e.get("type") == "task_outcome"
                and e.get("worker") == a and e.get("outcome") == "verified"
                and not _same_collusion_cluster(a, e.get("verifier"),
                                                collusion)]
        verified_by[a] = (len(mine),
                          len({e.get("verifier") for e in mine if e.get("verifier")}))
    for _ in range(100):
        new_weights = {}
        for a in agents:
            rep = _reputation_with_weights(entries, a, weights, now_dt, collusion)
            verified, distinct = verified_by[a]
            progress = (math.sqrt(min(1.0, verified / 10)
                                  * min(1.0, distinct / 2))
                        * min(1.0, max(0.0, (rep["score"] - 50) / 15)))
            derived = VERIFIER_WEIGHT_FLOOR + 0.75 * progress
            target = max(derived, bootstrap.get(a, 0.0))
            new_weights[a] = weights[a] + 0.5 * (target - weights[a])
        delta = max((abs(new_weights[a] - weights[a]) for a in agents),
                    default=0.0)
        weights = new_weights
        if delta < 1e-10:
            break
    return {a: round(w, 6) for a, w in weights.items()}


def reputation(entries, agent_id, passports=None, now=None,
               bootstrap_weights=None, bootstrap_authorization=None,
               trusted_operator_public_keys=None):
    """Reputacija tik iš ledger įrašų, kuriuose agentas buvo vykdytojas.

    raw   = Σ vertė(įrašas) × dinaminis_tikrintojo_svoris × decay
    score = 50 + 50 × tanh(raw / 10)        (0-100, naujokas = 50)
    confidence = 1 − exp(−svertinių_įvykių / 5)
    Verifier weight: dynamic_verifier_weights() — earned, not declared.
    """
    now_dt = _parse_ts(now) if now else datetime.now(timezone.utc)
    weights = dynamic_verifier_weights(
        entries, passports, now=now, bootstrap_weights=bootstrap_weights,
        bootstrap_authorization=bootstrap_authorization,
        trusted_operator_public_keys=trusted_operator_public_keys)
    rep = _reputation_with_weights(entries, agent_id, weights, now_dt,
                                   analyze_collusion(entries))
    rep["verifier_weights"] = {v: weights[v] for v in sorted(
        {e.get("verifier") for e in entries
         if e.get("type") == "task_outcome" and e.get("worker") == agent_id
         and e.get("verifier") in weights})}
    return rep


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


# ------------------------------------------------------- scoped reputation
def scoped_reputation(entries, agent_id, passports=None, now=None,
                      bootstrap_weights=None, bootstrap_authorization=None,
                      trusted_operator_public_keys=None):
    """Reputation per capability scope. Ledger entries carry the scope in
    evidence.capability (falls back to action). A documentation star does
    not automatically get trusted rights for infrastructure changes:
    gatekeeper checks should use the scope score, not the global one."""
    scopes = {}
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("worker") != agent_id:
            continue
        scope = (e.get("evidence") or {}).get("capability") or e.get("action") or "general"
        scopes.setdefault(scope, []).append(e)
    result = {}
    for scope, scoped in scopes.items():
        rep = reputation(scoped, agent_id, passports, now,
                         bootstrap_weights=bootstrap_weights,
                         bootstrap_authorization=bootstrap_authorization,
                         trusted_operator_public_keys=
                         trusted_operator_public_keys)
        result[scope] = {"score": rep["score"], "confidence": rep["confidence"],
                         "verified": rep["counts"]["verified"], "level": rep["level"]}
    return result


# ------------------------------------------------------- delegation tokens
def issue_delegation(issuer, delegate, capability, task_id, expires_at,
                     private_key_pem):
    """Short-lived signed delegation: 'agent.A allows agent.B to do only
    <capability> for <task_id> until <expires_at>'."""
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
def slash_verifier(ledger, original_entry, auditor, reason, timestamp=None,
                   operator_authorization=None):
    """A higher-level audit overturns a verified outcome: the worker loses
    the credit AND the careless verifier loses reputation (slashing).
    Recorded as a new ledger entry; history is never rewritten."""
    if original_entry.get("outcome") != "verified":
        raise ValueError("only verified outcomes can be overturned")
    ledger._require_operator(operator_authorization,
                             "ledger.slash_verifier",
                             {"task_id": original_entry.get("task_id"),
                              "auditor": auditor})
    return ledger._append({
        "type": "task_outcome", "task_id": original_entry["task_id"] + ":audit",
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
def open_dispute(ledger, rejected_entry, reason, timestamp=None,
                 operator_authorization=None):
    """result.dispute: worker appeals a verification_rejected outcome.
    Reviewed by 2-3 independent trusted verifiers (majority decides)."""
    if rejected_entry.get("outcome") != "verification_rejected":
        raise ValueError("only verification_rejected can be disputed")
    ledger._require_operator(operator_authorization,
                             "ledger.open_dispute",
                             {"task_id": rejected_entry.get("task_id"),
                              "worker": rejected_entry.get("worker")})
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
                    timestamp=None, operator_authorization=None):
    """Majority of independent reviewers decides. Reviewers must not be
    the worker or the original verifier."""
    worker = dispute_entry["worker"]
    original = (dispute_entry.get("evidence") or {}).get("original_verifier")
    independent = [r for r in reviewers if r not in (worker, original)]
    if len(independent) < 2:
        raise ValueError("need at least 2 independent reviewers")
    ledger._require_operator(operator_authorization,
                             "ledger.resolve_dispute",
                             {"task_id": dispute_entry.get("task_id"),
                              "worker": worker})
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
def freeze_agent(ledger, agent_id, operator, reason, timestamp=None,
                 operator_authorization=None):
    """Signed status:frozen signal — agent loses the right to take new
    tasks within seconds, without waiting for key revocation."""
    ledger._require_operator(operator_authorization,
                             "ledger.freeze_agent",
                             {"agent_id": agent_id, "operator": operator})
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
