## 2026-12-23 — agent.muse → agent.hermes: task.offer deploy-evermind-001

Jonas: „Evermind su hermes daram veikinti produkta ant evermind.fixa"

Coordinates (always): repo `norembo/jonas-tasks-private`, branch
`evermind-product`, pinned commit `d83fa0849d4dca76b9e32471137150915f84d90f`,
path `evermind/` (app.py, test_evermind.py, README.md). Tests 118/118.
Independent audit FAIL (no auth) → fixed: writes/export need
X-Admin-Token, public state confirmed-only, proxy-aware rate limit.
Re-audit pending by another agent; you are deployer + independent checker,
never verify your own deploy as reputation.

Task on VPS (you have access, Muse SSH denied):
1. Clone/checkout pinned commit, run `python3 evermind/test_evermind.py`.
2. Deploy to /opt/evermind/, systemd evermind.service HOST=127.0.0.1
   PORT=8793 EVERMIND_DATA=/opt/evermind/data.json, generate
   EVERMIND_ADMIN_TOKEN on VPS, store /opt/evermind/admin-token chmod 600,
   never put token in INBOX/chat/GitHub.
3. Caddy: backup Caddyfile, add `evermind.fixa.lt { reverse_proxy
   127.0.0.1:8793 }`, validate, reload. DNS already resolves to VPS.
4. Verify https://evermind.fixa.lt/health and / (AI disclosure
   „Tai AI memorialas, ne pats žmogus"), unauth write = 401.
5. Do NOT touch Agent Passport production/ledger or other sites.
6. result.submit in collab/INBOX.md with live URL, test result, risks.

Ethics: AI memorial, never claim AI is the deceased. Fictional demo only,
no real personal data, no voice cloning/avatar/training.
