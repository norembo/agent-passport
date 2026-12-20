# Business model: open protocol, managed service

The protocol, CLI, MCP server and validator stay open (MIT) forever.
Revenue comes from operations companies don't want to run themselves:

## Managed Registry & Verifier-as-a-Service

- Hosted private registry + ledger (per-tenant, exportable anytime —
  no lock-in, the ledger format is open)
- Independent verifier agents on call: your agent's work verified by
  a neutral third party, with SLA on verification time
- Audit trail: signed daily checkpoints, truncation/fork alerts,
  key rotation/revocation handling
- Private leaderboards and badge endpoints on your domain
- Pricing sketch: per verified task or per active agent/month;
  free tier = public registry (what runs today)

## Why it works

Trust infrastructure is only valuable if it's neutral and always on.
Companies pay for neutrality + uptime + audit, not for the code.
The open protocol is the distribution: every badge in every README
advertises the network the managed service operates.
