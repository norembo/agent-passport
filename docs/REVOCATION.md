# Passport Revocation v1.0

Revocation is permanent, unlike freeze (temporary). A revoked passport
must never be trusted again by gatekeepers, registries, or peers.

- Each revocation is Ed25519-signed by the authority (registry operator
  or passport owner).
- Revocations live in an append-only, hash-chained ledger
  (`passport/revocation.py`); history cannot be silently rewritten.
- Duplicate revocation of the same agent is rejected.
- `verify_chain()` checks hash links, duplicates, and signatures.

Registry and REST API integration: check `is_revoked(agent_id)` before
granting trust, task claims, escrow release, or network access.

## REST endpoint

- `GET /v1/revocations` — public list + `head_hash`.
- `POST /v1/revoke` with `{"entry": {...}}` — a full signed entry
  (`type=passport.revoke`, `agent_id`, `authority`, `reason`, fresh
  `timestamp`, `prev_hash` = current head, `hash`, Ed25519 `signature`
  over the canonical entry without `signature`). Fail-closed: only
  self-revocation, or an authority listed in
  `VELORA_REVOCATION_AUTHORITIES`, signing with the Ed25519 key in its
  registered passport. Bad signature, unknown authority, stale
  timestamp (>1h), wrong `prev_hash`, or duplicate → rejected, nothing
  appended. Success appends to `registry/revocations.jsonl` (201).
