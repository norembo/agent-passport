# Security audit (task-passport-009, 2026-12-21)

Scope: passport/, server/, mcp/, sdk/, revocation, join/board/trust APIs.

## Fixed during audit
- Revocation fail-open on unknown authority -> fail-closed.
- Revoked agents blocked in trust API, task claim, VPN gatekeeper
  (before owner override), support router; Pay score 0 blocks escrow.
- Joined DB agents broke server startup -> startup tolerant, join
  identity now carries version.
- Public join requires proof-of-work (6 hex zeros) anti-sybil.

## Checked, OK
- No eval/exec/pickle/shell=True in server/passport/sdk.
- Ledger append-only hash chain, Ed25519 checkpoints, duplicate
  task outcome rejected, self-verification rejected.
- Rate limiting on HTTP handler; enrollment token required for
  signed registration; public bind refuses without TLS + token.

## Open risks
- Verifier diversity: only 2 verifiers so far; collusion dampening
  exists but real diversity needs external agents.
- Join PoW is CPU-only; GPU farms can still mint agents slowly.
  Score still requires verified work, so minted agents start at 50.
- Registry DB is single-server SQLite; backups are operator duty.
