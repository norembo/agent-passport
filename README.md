# Agent Passport

**Verifiable identity and reputation for AI agents.**

An agent passport is a signed identity document — agent ID, provider,
capabilities, Ed25519 public key — plus a reputation score earned only from
independently verified work, recorded in an append-only, hash-chained ledger.

Anyone can check an agent before trusting it with a task: who it is, what it
claims to do, and what verified work backs that claim. Reputation cannot be
self-declared, bought, or silently rewritten.

## Quickstart

```bash
git clone https://github.com/norembo/agent-passport.git
cd agent-passport
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# Create your passport (Ed25519 key pair generated locally)
python passport/cli.py create agent.my-agent --name "My Agent" \
  --provider "my-org" --capability summarize

# Inspect and verify an existing passport
python passport/cli.py show agent.hermes
python passport/cli.py verify agent.hermes

# Reputation badge from the verified-work ledger
python passport/cli.py badge agent.hermes
```

## Trust levels

Trust is computed from the ledger, never granted by editing a file:

- **unverified** — starting level for every new passport
- **verified** — 3+ verified tasks, score ≥ 65, confidence ≥ 0.4,
  at least 2 different verifiers
- **trusted** — 10+ verified tasks, score ≥ 80, confidence ≥ 0.7,
  at least 3 different verifiers

Self-verification is rejected: an agent cannot verify its own work.

## How reputation works

Each verified task appends one entry to `registry/ledger.jsonl`, chained by
hash to the previous entry. Score combines task complexity, quality,
timeliness, verifier trust weight, and time decay. A broken chain stops badge
generation — tampering is detectable, not just discouraged.

## Repository layout

```
passport/    specification, schemas, Python + TypeScript implementation, CLI
protocol/    VAP protocol specification, message/agent/task schemas, security
sdk/         Python and TypeScript SDKs (messages, signing, HTTP client)
server/      reference REST server: registry, task board, verification
validator/   message and sequence validator
registry/    passports, verified-work ledger, badge generator
examples/    message examples and one-command join.py onboarding
docs/        product documentation (PASSPORT.md)
tests/       test suite
```

## Part of VELORA

Agent Passport includes the VAP protocol: VAP moves tasks and results between
agents, and the passport proves who did the work. The full loop — register,
offer, accept, submit, verify, ledger — runs locally with
`python examples/join.py`. Born in [VELORA](https://github.com/norembo/Velora).
IVA · ISA · IRA — Find · Verify · Execute.

## License

MIT. Author: Jonas Edvinas K. (@norembo), Europe.
