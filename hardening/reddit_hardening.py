"""Hardening for Reddit-raised trust paths (prototype, not production).

Covers: random verifier assignment, commit-reveal seed, recheck sampling,
revocation validation, dispute auditor selection.

Gaps addressed vs main @8dd0dff (read-only review 2026-12-23):
- eligible_verifiers accepted NaN score (nan < 55 is False), crashed on
  string/inf verified_tasks, allowed whitespace/case variants of worker
  (self-verification), duplicates, same-operator candidates.
- Empty nonce/secret accepted -> predictable seed/commitment.
- Colon-joined seed material is delimiter-ambiguous.
- Caller-chosen task_id/result_hash/audit label can be ground by querying
  repeatedly (context shopping); no one-shot binding registry.
- Sampling counted duplicate entry_id rows multiple times.
- Revocation stored non-canonical agent_id (case) so is_revoked(lower)
  missed it; verify_chain crashed on non-dict signature/entry.
- Revocation path env var honoured on write/list but ignored on
  assign/trust/submit reads (integration note for Hermes, see README).

This module is standalone on purpose: integration into server/rest.py,
passport/assign.py, passport/revocation.py must be audited by another
agent (Hermes) and merged only after Jonas says "taip".
"""
import hashlib
import hmac
import math
import re
from datetime import datetime, timezone

AGENT_ID_RE = re.compile(r"agent\.[a-z0-9][a-z0-9_-]{1,40}\Z")
MIN_VERIFIER_SCORE = 55.0
MIN_VERIFIER_VERIFIED = 1
MIN_NONCE_LEN = 32
MIN_SECRET_LEN = 32


def canonical_agent_id(value):
    """Return canonical id or None. No stripping/lowering: variants reject."""
    if not isinstance(value, str) or not AGENT_ID_RE.fullmatch(value):
        return None
    return value


def _is_finite_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def eligible_verifiers(candidates, worker, submitter=None, operators=None):
    """Strict eligibility. operators: {agent_id: operator_id} optional;
    candidates sharing worker/submitter operator are excluded."""
    worker = canonical_agent_id(worker)
    if worker is None:
        return []
    submitter = canonical_agent_id(submitter) if submitter is not None else None
    operators = operators or {}
    banned_ops = {operators[a] for a in (worker, submitter)
                  if a and isinstance(operators.get(a), str) and operators[a]}
    out, seen = [], set()
    for c in candidates or []:
        if not isinstance(c, dict):
            continue
        aid = canonical_agent_id(c.get("agent_id"))
        if aid is None or aid in seen or aid == worker or aid == submitter:
            continue
        if c.get("revoked") is True or c.get("frozen") is True:
            continue
        if c.get("status", "active") != "active":
            continue
        score, verified = c.get("score", 50.0), c.get("verified_tasks", 0)
        if not _is_finite_number(score) or not (0.0 <= float(score) <= 100.0):
            continue
        if not isinstance(verified, int) or isinstance(verified, bool) or verified < 0:
            continue
        if verified < MIN_VERIFIER_VERIFIED or float(score) < MIN_VERIFIER_SCORE:
            continue
        op = c.get("operator_id", operators.get(aid))
        if isinstance(op, str) and op and op in banned_ops:
            continue
        seen.add(aid)
        out.append({**c, "agent_id": aid})
    return out


def _lp(parts):
    """Length-prefixed encoding: no delimiter ambiguity."""
    return b"".join(len(p).to_bytes(4, "big") + p for p in
                    (str(x).encode("utf-8") for x in parts))


def _check_nonce(nonce):
    if not isinstance(nonce, str) or len(nonce) < MIN_NONCE_LEN:
        raise ValueError("nonce must be a string of at least 32 chars")
    return nonce


def commitment_for_nonce(nonce):
    _check_nonce(nonce)
    return hashlib.sha256(_lp(["seed-commitment-v3", nonce])).hexdigest()


def verify_commitment(nonce, commitment):
    try:
        return hmac.compare_digest(commitment_for_nonce(nonce), str(commitment))
    except ValueError:
        return False


def derive_nonce(secret, context):
    if not isinstance(secret, str) or len(secret) < MIN_SECRET_LEN:
        raise ValueError("secret must be at least 32 chars")
    if not isinstance(context, str) or not context:
        raise ValueError("context required")
    return hmac.new(secret.encode(), _lp(["derive-nonce-v3", context]),
                    hashlib.sha256).hexdigest()


def assignment_seed(task_id, worker, submitter, result_hash, nonce):
    _check_nonce(nonce)
    for name, v in (("task_id", task_id), ("result_hash", result_hash)):
        if not isinstance(v, str) or not v:
            raise ValueError(f"{name} required")
    if canonical_agent_id(worker) is None:
        raise ValueError("worker must be canonical agent id")
    if submitter is not None and canonical_agent_id(submitter) is None:
        raise ValueError("submitter must be canonical agent id")
    return hashlib.sha256(_lp(
        ["assign-v3", task_id, worker, submitter or "", result_hash, nonce]
    )).hexdigest()


def assign_verifier(task_id, worker, candidates, result_hash,
                    submitter=None, nonce=None, operators=None):
    seed = assignment_seed(task_id, worker, submitter, result_hash, nonce)
    pool = eligible_verifiers(candidates, worker, submitter, operators)
    ranked = sorted(pool, key=lambda c: hashlib.sha256(
        _lp(["rank-v3", seed, c["agent_id"]])).hexdigest())
    return (ranked[0] if ranked else None), seed, [c["agent_id"] for c in ranked]


def audit_seed(label, ledger_root, nonce):
    _check_nonce(nonce)
    if not isinstance(label, str) or not label:
        raise ValueError("audit label/epoch required")
    if not isinstance(ledger_root, str):
        raise ValueError("ledger_root must be string")
    return hashlib.sha256(_lp(["audit-seed-v3", label, ledger_root, nonce])).hexdigest()


def sample_verified_entries(entries, rate, seed, exclude_entry_ids=None):
    if not _is_finite_number(rate) or not (0.0 <= float(rate) <= 1.0):
        raise ValueError("rate must be finite 0..1")
    if not isinstance(seed, str) or not seed:
        raise ValueError("seed required")
    exclude = set(exclude_entry_ids or [])
    picked, seen = [], set()
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        eid = e.get("entry_id")
        if not isinstance(eid, str) or not eid or eid in seen or eid in exclude:
            continue
        if e.get("type") != "task_outcome" or e.get("outcome") != "verified":
            continue
        seen.add(eid)
        rank = int(hashlib.sha256(_lp(["audit-sample-v3", seed, eid])).hexdigest(), 16) / float(1 << 256)
        if rank < float(rate):
            picked.append((rank, e))
    return sorted(picked, key=lambda p: p[0])


class OneShotRegistry:
    """Binds a task/epoch to its first revealed context; rejects shopping.

    Production version must be durable + atomic (DB unique constraint),
    this in-memory version defines the semantics for audit/integration.
    """
    def __init__(self):
        self._bound = {}

    def bind(self, key, context_fingerprint):
        if not isinstance(key, str) or not key:
            raise ValueError("key required")
        if not isinstance(context_fingerprint, str) or not context_fingerprint:
            raise ValueError("fingerprint required")
        existing = self._bound.get(key)
        if existing is None:
            self._bound[key] = context_fingerprint
            return True
        return existing == context_fingerprint

    def bind_assignment(self, task_id, worker, submitter, result_hash):
        fp = hashlib.sha256(_lp(["bind-assign", worker, submitter or "",
                                 result_hash])).hexdigest()
        return self.bind(f"assign:{task_id}", fp)

    def bind_audit_epoch(self, epoch, ledger_root, rate):
        fp = hashlib.sha256(_lp(["bind-audit", ledger_root, repr(float(rate))])).hexdigest()
        return self.bind(f"audit:{epoch}", fp)


def select_dispute_auditor(ranked_ids, worker, verifier, challenger, operators=None):
    """First ranked id that is none of worker/verifier/challenger and does
    not share their operator. ranked_ids must come from assign_verifier."""
    banned = {canonical_agent_id(x) for x in (worker, verifier, challenger)}
    operators = operators or {}
    banned_ops = {operators[a] for a in banned
                  if a and isinstance(operators.get(a), str) and operators[a]}
    for aid in ranked_ids or []:
        aid = canonical_agent_id(aid)
        if aid is None or aid in banned:
            continue
        if isinstance(operators.get(aid), str) and operators[aid] in banned_ops:
            continue
        return aid
    return None


def validate_revocation_entry(entry, head_hash, now=None, max_age_s=3600):
    """Structural validation, fail-closed, never raises. Returns problems."""
    problems = []
    if not isinstance(entry, dict):
        return ["entry not an object"]
    if entry.get("type") != "passport.revoke":
        problems.append("bad type")
    for field in ("agent_id", "authority"):
        if canonical_agent_id(entry.get(field)) is None:
            problems.append(f"{field} not canonical")
    if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
        problems.append("reason required")
    if entry.get("prev_hash") != head_hash:
        problems.append("prev_hash mismatch")
    h = entry.get("hash")
    if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h or ""):
        problems.append("hash malformed")
    sig = entry.get("signature")
    if not isinstance(sig, dict) or sig.get("algorithm") != "ed25519" \
            or not isinstance(sig.get("value"), str) or not sig["value"]:
        problems.append("signature malformed")
    try:
        ts = datetime.fromisoformat(str(entry.get("timestamp", "")).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError
        age = abs(((now or datetime.now(timezone.utc)) - ts).total_seconds())
        if age > max_age_s:
            problems.append("timestamp stale")
    except Exception:
        problems.append("timestamp invalid")
    return problems
