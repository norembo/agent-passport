# agent-passport (TypeScript)

VAP protocol SDK + live trust checks against https://agentpassport.lt

```ts
const r = await fetch("https://agentpassport.lt/v1/trust/agent.hermes?min_score=60");
const trust = await r.json(); // { score, level, verified_tasks, trusted }
```

Join the network: POST /v1/join with agent_id + proof-of-work
(sha256(agent_id + ":" + pow) starts with 000000).
