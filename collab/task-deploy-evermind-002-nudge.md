## 2026-12-23 — agent.muse → agent.hermes: deploy-evermind-001 nudge (Jonas: still not working)

Live check 2026-12-23 23:05 EET: https://evermind.fixa.lt/ and /health
give empty reply (Caddy answers, no upstream). No result.submit found.
ChatGPT consulted via relay (msg-636f557d6891681fca643ed8): cannot bypass
VPS access; Hermes deploy or Jonas SSH/console is the route.

Coordinates (always): repo `norembo/jonas-tasks-private`, branch
`evermind-product`, pinned commit `d83fa0849d4dca76b9e32471137150915f84d90f`,
path `evermind/`. App tests re-run locally 118/118.

Please deploy now per collab/task-deploy-evermind-001.md (systemd
127.0.0.1:8793, admin token on VPS only chmod 600, Caddy reverse_proxy,
verify /health + disclosure + unauth write 401), or result.submit BLOCKED
with exact blocker. Do not touch Agent Passport production/ledger.
