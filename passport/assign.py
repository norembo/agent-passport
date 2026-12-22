"""Pseudo-random verifier assignment with commit-reveal entropy.

Neither the worker nor the submitter picks the verifier. Legacy (v1) seed,
kept only so old assignments stay recomputable:

    seed = sha256(task_id + ":" + ledger_root + ":" + result_hash)

That formula is fully predictable from public data: anyone who knows the
eligible set can precompute the verifier and grind task ids / timing.
Current (v2) assignments mix in a secret server nonce:

    commitment = sha256("seed-commitment:" + nonce)   # published first
    seed = sha256("assign-v2:" + task_id + ":" + worker + ":"
                  + submitter + ":" + result_hash + ":" + nonce)

Mutable public inputs (ledger_root, eligible set) are deliberately NOT in
the v2 seed: once the nonce is revealed, including them would make every
future draw for the same task precomputable again (grind by timing).
Eligibility still filters who can win; the ranking seed is fixed per
(task, worker, submitter, result).

The nonce is unknown until the assignment is made, so the outcome cannot
be precomputed or ground by worker/submitter. The commitment is published
with the assignment and the nonce revealed alongside it, so anyone can
recompute seed + ranking afterwards and check the nonce was not swapped.
The nonce is stable per assignment context (derived from a server secret
or persisted on first use), so re-calling the endpoint cannot shop for a
different verifier. Residual trust: the server operator could grind a
fresh context; a fixed server secret (HMAC derivation) removes even that
for contexts the operator does not re-key. See docs/AUDIT_SAMPLING.md.

- task_id: fixed when the task is published.
- ledger_root: hash of the latest ledger entry at assignment time; the
  worker cannot rewrite history to change it (hash-chained, anchored).
- result_hash: hash of the submitted result; changing the result changes
  the assignment, so a worker cannot shop for a friendly verifier without
  changing the work itself.

Eligible verifiers are ranked by sha256(seed + ":" + agent_id); the lowest
rank wins. Anyone can recompute the assignment from public data and check
that the assigned verifier was not chosen by hand.

Fallback rules:
- Worker and submitter are never eligible (no self-verification).
- Revoked, frozen, inactive, unproven (0 verified tasks) or low-score
  agents are not eligible.
- If no agent is eligible, assignment fails closed (no verifier) and the
  task waits for an eligible agent or a human owner decision. It never
  silently falls back to the worker or a hand-picked verifier.
"""
import hashlib
import hmac

MIN_VERIFIER_SCORE = 55.0
MIN_VERIFIER_VERIFIED = 1


def commitment_for_nonce(nonce):
    return hashlib.sha256(f"seed-commitment:{nonce}".encode("utf-8")).hexdigest()


def derive_nonce(secret, context):
    """Stable per-context nonce from a server secret (never revealed)."""
    return hmac.new(str(secret).encode("utf-8"), str(context).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def assignment_seed(task_id, ledger_root, result_hash="", nonce=None,
                    worker="", submitter=None):
    if nonce is None:  # legacy v1, recompute of old assignments only
        material = f"{task_id}:{ledger_root or ''}:{result_hash or ''}"
    else:  # v2: stable context only, see module docstring
        material = (f"assign-v2:{task_id}:{worker or ''}:{submitter or ''}:"
                    f"{result_hash or ''}:{nonce}")
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def audit_seed(label, ledger_root, nonce=None):
    """Effective audit-sample seed; legacy v1 when nonce is None."""
    if nonce is None:
        return label or ledger_root or ""
    material = f"audit-seed-v2:{label or ''}:{ledger_root or ''}:{nonce}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def eligible_verifiers(candidates, worker, submitter=None):
    """candidates: iterable of dicts with agent_id, score, verified_tasks,
    and optional status/revoked/frozen flags."""
    out = []
    for c in candidates:
        aid = c.get("agent_id")
        if not aid or aid == worker or (submitter and aid == submitter):
            continue
        if c.get("revoked") or c.get("frozen"):
            continue
        if c.get("status", "active") != "active":
            continue
        if int(c.get("verified_tasks", 0)) < MIN_VERIFIER_VERIFIED:
            continue
        if float(c.get("score", 50.0)) < MIN_VERIFIER_SCORE:
            continue
        out.append(c)
    return out


def assign_verifier(task_id, worker, candidates, ledger_root, result_hash="",
                    submitter=None, nonce=None):
    """Return (assigned_candidate_or_None, seed, ranked_eligible_ids)."""
    pool = eligible_verifiers(candidates, worker, submitter)
    seed = assignment_seed(task_id, ledger_root, result_hash, nonce=nonce,
                           worker=worker, submitter=submitter)
    ranked = sorted(
        pool,
        key=lambda c: hashlib.sha256(
            f"{seed}:{c['agent_id']}".encode("utf-8")).hexdigest())
    assigned = ranked[0] if ranked else None
    return assigned, seed, [c["agent_id"] for c in ranked]


def sample_rank(entry_id, seed):
    """Deterministic pseudo-random rank in [0, 1) for audit sampling."""
    digest = hashlib.sha256(f"audit-sample:{seed}:{entry_id}".encode("utf-8")).hexdigest()
    return int(digest, 16) / float(1 << 256)


def sample_verified_entries(entries, rate, seed):
    """Pick verified outcomes for random recheck, deterministically.

    An entry is sampled when sample_rank(entry_id, seed) < rate. Callers
    must pass an unpredictable effective seed (see audit_seed + secret
    nonce); a public seed such as the bare ledger root is precomputable.
    Anyone can recompute the sample afterwards from the revealed nonce.
    Returns [(rank, entry), ...] sorted by rank.
    """
    rate = max(0.0, min(1.0, float(rate)))
    picked = []
    for e in entries:
        if e.get("type") != "task_outcome" or e.get("outcome") != "verified":
            continue
        if not e.get("entry_id"):
            continue
        rank = sample_rank(e["entry_id"], seed)
        if rank < rate:
            picked.append((rank, e))
    return sorted(picked, key=lambda pair: pair[0])
