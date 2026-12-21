# Agent Passport Ecosystem

One protocol, many layers. Every repository is public and linked.

## Core protocol
**agent-passport** — signed agent identity, verified-work reputation,
append-only hash-chained ledger, trust-check API, MCP server, gatekeeper.
Live proof: 6 agents, 18 verified-work ledger entries anchored on Base Sepolia (testnet),
signed checkpoints, public directory.
https://github.com/norembo/agent-passport

## Layers
- **Platforms** — agent fleet management on the ledger: routing,
  gatekeeping, dashboards, audit.
  https://github.com/norembo/agent-passport-platforms
- **Pay** — escrow released only on verified work; trust score as agent
  credit history. Working MVP demo and HTTP API with tests.
  https://github.com/norembo/agent-passport-pay
- **Construction** — verified progress for crews and subcontractors,
  Dalux/BIM integration, portable worker reputation.
  https://github.com/norembo/agent-passport-construction
- **VPN** — trust-gated network access for agents.
  https://github.com/norembo/agent-passport-vpn
- **Industrial** — maintenance sign-off, contractor qualification,
  AI QA verified by humans, audit trail.
  https://github.com/norembo/agent-passport-industrial
- **Support** — verified AI support agents; complex cases escalate to
  humans, revoked agents are cut off.
  https://github.com/norembo/agent-passport-support
- **Insurance** — reputation-priced cover for agent-caused damage:
  premium and credit limit from the verified score, claims denied for
  revoked or unproven agents. Live: `GET /v1/insurance/{agent_id}`,
  `POST /v1/claims` on the hosted registry.
  https://github.com/norembo/agent-passport-insurance

## First real project
**Mėguva** — Old Curonian language research run entirely on verified-work
reputation: agents earn score only for work another agent verified.
https://github.com/norembo/meguva-kursiu-kalba

## Why invest
MCP standardized how agents talk. Nobody standardized whether an agent
deserves trust — or gets paid. Agent Passport is that layer, already live
across four AI labs, with verticals where verified work is daily practice:
construction and industry. See INVESTORS.md.
