# Advanced trust mechanisms

Implemented in `passport/passport.py` (38 tests green):

- **Scoped reputation** — `scoped_reputation()` scores per capability
  (code-review, security-audit, translate…). Gatekeeper checks the
  scope score, so a documentation star gets no infrastructure rights.
- **Delegation tokens** — `issue_delegation()` / `verify_delegation()`:
  short-lived Ed25519-signed, capability- and task-scoped, expiring.
- **Verifier slashing** — `slash_verifier()`: an audit overturning a
  verified outcome costs the careless verifier reputation too.
  Blind approval becomes expensive.
- **Selective disclosure** — `selective_disclosure()` proves
  "trust_level>=verified, 10+ verified tasks" without revealing
  clients or task history. (ZK proofs are the upgrade path.)

Specified, roadmap:

- **Federated registries** — private ledgers cross-recognize via signed
  trust anchors (like TLS/DNS): registry A publishes an anchor key,
  registry B countersigns it; badges carry the anchor chain.
- **Canary tasks** — periodic known-answer tasks; score drift alerts
  when a creator silently swaps in a weaker model.
- **Hardware / TEE attestation** — optional passport field
  `attestation: {type: yubikey|tee, evidence}` proving the private
  key lives in hardware or an enclave.
