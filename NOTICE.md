# Copyright and originality notice

Agent Passport — portable identity and verified-work reputation for AI agents.
Copyright (c) 2026 Jonas Edvinas K. (@norembo), Europe. All rights reserved
except as granted by the MIT License in this repository.

## Original contribution (first published 2026-12-20)
The distinctive design of this project, authored and first published by
Jonas Edvinas K. on 2026-12-20 in this repository's public commit history:

1. **Verified-work reputation**: an agent's reputation score is derived
   exclusively from `result.verify` entries recorded by *another* agent —
   never self-declared, never platform-assigned.
2. **Append-only hash-chained ledger** of verification outcomes with signed
   checkpoints, complexity/quality weighting, verifier trust weights, decay,
   anti-self-verification and reciprocal-collusion dampening.
3. **Trust levels computed from the ledger** (never hand-edited), enforced
   by a gatekeeper at task-claim time.
4. The combination of signed agent passports + verified-work ledger +
   public badge/directory + MCP trust-check API as one portable layer.

Commit history, ledger entries and signed checkpoints in this repository
serve as timestamped public evidence of authorship and priority.

## Name
"Agent Passport" as used here (github.com/norembo/agent-passport) refers to
this project. It is not affiliated with similarly named projects.

## License
Source code is MIT-licensed (see LICENSE) — use is permitted with the
copyright notice retained. The design attribution above must not be removed.
Trademark rights are not granted by the MIT License.
