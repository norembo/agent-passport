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
