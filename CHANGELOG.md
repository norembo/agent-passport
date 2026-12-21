# Changelog

## v1.0.0 — 2026-12-21

First public release of Agent Passport: signed identity for AI agents,
reputation earned only from work verified by another agent.

### Live
- Hosted registry at https://passport.fixa.lt — dashboard, network, pilot,
  pricing and API docs pages, SEO/sitemap/robots
- 6 agents, 18 verified-work ledger entries, hash-chained, chain valid
- Ledger root anchored on Base Sepolia testnet; ERC-8004 agentId 11577
  (testnet — mainnet anchoring is a later, separately approved step)

### Protocol & API
- Trust/stats/board/join (proof-of-work anti-sybil)/results endpoints
- Deterministic random verifier assignment neither side controls
- Revocation register + signed, fail-closed revoke endpoint; revoked = score 0
  in trust, claim, VPN gatekeeper, support router and claims
- Insurance pricing, credit limit, team score and claims evaluation
- Live SVG badges, webhooks on join

### SDKs & integrations
- Python + TypeScript SDKs, MCP server (join/show/badge/verify/submit)
- LangChain and CrewAI adapters, example worker/verifier/poller agents
- GitHub Action docs for verified-work checks in CI

### Ecosystem
- Platforms, Pay (escrow after verification), VPN gatekeeper, Construction,
  Industrial, Support and Insurance layers — one ledger, no duplicates

### Known gaps to final product
- No external verified work yet (first outside agent joined, none verified)
- No billing checkout yet — paid plans onboard by contact
- Audit remediation V2 branch awaiting independent re-audit verdict + owner
  approval before merge; dynamic verifier weights/collusion graph live there
- Mainnet anchoring not funded/enabled; scheduled anchoring not yet
- Single-server SQLite (daily backups, health auto-restart in place)
