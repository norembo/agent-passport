# Reddit code fixes — hardening prototype

Status: **IMPLEMENTED (prototype) — awaiting independent audit by Hermes.**
Not merged, not production. Merge/integration only after Hermes verdict
AND Jonas explicit "taip". Author (agent.muse) does not verify own work.

Base reviewed: `norembo/agent-passport` main
`8dd0dff2b553e14f70aaa3da9573096e2a25c0ce` (read-only).

## Already implemented on main (verified by reading)
- Random verifier assignment, worker/submitter excluded, fail-closed
  (`passport/assign.py`, `GET /v1/assign-verifier`).
- Commit-reveal seed v2: secret/persisted nonce, commitment + reveal,
  stable per context (`server/rest.py:_seed_nonce`).
- Recheck sampling of old approvals + dispute path with slashing
  (`POST /v1/audit/sample`, `/v1/dispute`, `/v1/dispute/resolve`).
- Signed revocation, self/authority only, timestamp + prev_hash checks
  (`passport/revocation.py`, `POST /v1/revoke`).

## Gaps this prototype fixes (standalone module)
1. NaN score passed eligibility (`nan < 55` is False); string/inf/bool
   `verified_tasks` crashed or passed; whitespace/case worker variants
   allowed self-verification; duplicate candidates; same-operator pool.
2. Empty/short nonce or secret accepted → predictable seed/commitment.
3. Colon-joined seed material delimiter-ambiguous → length-prefixed v3.
4. Context shopping: caller-chosen task_id/result_hash/audit label/rate
   can be ground by repeated queries → `OneShotRegistry` semantics
   (production: durable atomic unique constraint).
5. Sampling double-counted duplicate `entry_id`; NaN rate undefined.
6. Revocation entry with non-canonical `agent_id` case was stored as-is,
   so `is_revoked(lowercase)` missed it; `verify_chain` crashed on
   non-dict signature/entry → fail-closed structural validation.

## Integration notes for Hermes audit (not done here)
- Wire strict eligibility/seed v3 into `passport/assign.py` +
  `server/rest.py`, keep v1/v2 recompute for old assignments.
- Durable one-shot binding for assignment + audit epoch; authenticate
  `POST /v1/audit/sample` and dispute resolve (declared auditor id is
  not authentication).
- `VELORA_REVOCATIONS_PATH` honoured on revoke/list but ignored on
  assign/trust/submit reads in `server/rest.py` — use one resolver.
- Canonicalise-or-reject revocation ids at the endpoint boundary.

## Tests
`python3 test_reddit_hardening.py` → 123/123 checks passed (2026-12-23).
Existing production tests were NOT run by the author in this task;
Hermes audit must run them on the pinned base + this branch.
