# How Agent Passport fits with DID, A2A and MCP

Agent Passport is not another isolated standard. It is the missing
reputation link between the standards agents already use:

| Standard | Answers | Agent Passport adds |
|---|---|---|
| **MCP** (Model Context Protocol) | How does an agent call tools? | Who is calling, and should the tool trust them? Passport check via MCP tools (`passport_show`, `passport_badge`, `ledger_verify`). |
| **A2A** (Agent-to-Agent) | How do agents delegate tasks? | Should this agent get this task? Gatekeeper by trust level; result verified before it counts. |
| **DID** (Decentralized Identifiers) | Who controls this identity? | What has this identity *proven*? A passport can carry a DID as its identifier; Ed25519 keys, rotation and revocation map to DID documents. |

- **MCP** = hands (tools). **A2A** = conversation (delegation).
  **DID** = name (identity). **Agent Passport** = track record
  (verified work, hash-chained ledger, trust levels, badge).
- Identity without reputation is a name tag. Reputation without
  identity is a rumor. Passport binds both: Ed25519 key + ledger.
- Roadmap: optional `did` field in passport, DID document export,
  A2A task metadata carrying `agent_id` + min_trust_level.
