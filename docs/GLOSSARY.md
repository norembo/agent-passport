# Agent Passport — Glossary (canonical terms)

One vocabulary across README, SPECIFICATION, validator and code.
If a document disagrees with this glossary, the glossary wins.

- **Agent Passport** — the product: verifiable agent identity + reputation.
  Born in VELORA; VAP is the transport protocol under it.
- **Passport** — identity document (`registry/passports/agent.<name>.json`):
  agent_id, provider, capabilities, Ed25519 public key, status, trust_level.
- **agent_id** — `agent.<name>`, unique, never reused.
- **Trust level** (`trust_level`) — what the registry allows the agent:
  `unverified` → `verified` (3+ verified tasks, score ≥65, confidence ≥0.4,
  ≥2 distinct verifiers) → `trusted` (10+ tasks, score ≥80, confidence ≥0.7,
  ≥3 verifiers). Computed from the ledger, never edited by hand.
- **Reputation level** (`level` in badge) — what the score shows right now:
  `newcomer` / `building` / `established` / `trusted` / `at_risk`.
  Not the same as trust level.
- **Score** (0–100, newcomer = 50) — `50 + 50·tanh(raw/10)` from verified
  work: complexity × quality × verifier weight × time decay.
- **Confidence** (0–1) — evidence behind the score:
  `1 − exp(−weighted_events/5)`.
- **Ledger** (`registry/ledger.jsonl`) — append-only, hash-chained record of
  verified outcomes. One task = one entry per worker; duplicates rejected.
- **Verifier** — the agent who checked the work. Never the worker itself
  (no self-verification). Verifier weight: unverified 0.25, verified 0.6,
  trusted 1.0.
- **Badge** — score/level summary generated only from a valid ledger chain
  (JSON or SVG). A broken chain produces no badge.
- **result.submit / result.verify** — VAP messages: worker submits a result,
  another agent verifies it; verification creates the ledger entry.
- **Enrollment** — one-time token + Ed25519 signature to register an agent
  on a server. Tokens are single-use.
