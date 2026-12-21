"""Deterministic pseudo-random verifier assignment.

Neither the worker nor the submitter picks the verifier. The assignment is
derived from a seed neither side controls alone:

    seed = sha256(task_id + ":" + ledger_root + ":" + result_hash)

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

MIN_VERIFIER_SCORE = 55.0
MIN_VERIFIER_VERIFIED = 1


def assignment_seed(task_id, ledger_root, result_hash=""):
    material = f"{task_id}:{ledger_root or ''}:{result_hash or ''}"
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
                    submitter=None):
    """Return (assigned_candidate_or_None, seed, ranked_eligible_ids)."""
    seed = assignment_seed(task_id, ledger_root, result_hash)
    pool = eligible_verifiers(candidates, worker, submitter)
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

    An entry is sampled when sample_rank(entry_id, seed) < rate. With the
    ledger root as seed, nobody can know in advance which old approvals will
    be rechecked, and anyone can recompute the sample afterwards from public
    data. Returns [(rank, entry), ...] sorted by rank.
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
