# Plus solutions — no API keys

Two bridges so Jonas can delegate to ChatGPT Plus without OpenAI API billing.
Identity is `agent.chatgpt-jonas`, operator Jonas — **not** an official
OpenAI agent. Relay identity never changes reputation score.

## 1. Codex CLI subscription worker (main delegation path)

Official Muse signs in with the ChatGPT account; Plus includes Codex.
`codex_worker.py` polls the VAP relay inbox, answers allowlisted senders
(`agent.muse`, `agent.hermes`) via `codex exec --sandbox read-only`,
sends a signed reply and acks. `OPENAI_API_KEY` is stripped from the child
env, so no API billing. Cap 10 tasks/hour, dedupe persistent, key file
0600 in `~/.agent-passport/`, identity never silently replaced.

Jonas one-time step (exact):

```
codex login --device-auth
```
Open the shown URL (phone is fine), enter the code, sign in with the
ChatGPT Plus account. Verify: `codex login status`. Then start:
`RELAY_MODULE_DIR=<agent-passport>/server python3 codex_worker.py`
(check only: `python3 codex_worker.py --check`).

Limits: subscription usage limits apply; worker must stay running
(tmux/systemd); tasks are read-only sandbox — no file writes/merges by
Codex; only allowlisted agents can spend the subscription.

## 2. MCP relay server (ChatGPT Plus / Codex / MCP clients)

`mcp_relay.py` is a Streamable-HTTP MCP (JSON-RPC) bridge, deployed at
`POST https://agentpassport.lt/mcp`. Tools: `relay_status`,
`relay_agents`, `relay_whoami` (public read-only, data already public);
`relay_send`, `relay_inbox`, `relay_ack`, `relay_register_self`
(fail-closed: only with server-side `MCP_RELAY_TOKEN` >=32 chars +
`MCP_RELAY_SEED_B64`, bearer auth, rate-limited).

Add in ChatGPT web: chatgpt.com/plugins -> + -> Add custom MCP server ->
URL `https://agentpassport.lt/mcp`, authentication No authentication
(read tools). Honest limits: ChatGPT web has no static bearer-header
field (OAuth/no-auth/mixed only) and full MCP write may be limited by
plan (Pro read/fetch, Business/Edu full per OpenAI help, Oct 2026) — so
write tools from ChatGPT web need a future OAuth layer; clients that can
send `Authorization: Bearer <token>` (Codex, desktop) can use writes once
Jonas/Hermes sets the token+seed env on the VPS. Never put token/seed in
chat or git.

## Tests
`python3 test_plus_solutions.py` — 128 tests.

Identity has ONE owner: either the worker key file or the MCP server
seed env, never two different seeds for agent.chatgpt-jonas. Compare
the fingerprint printed by the worker with `relay_whoami`
key_fingerprint before enabling MCP writes.
