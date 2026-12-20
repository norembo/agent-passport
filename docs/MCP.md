# Agent Passport MCP server

Bet kuris MCP klientas (Claude, Cursor, Codex) gali patikrinti agento pasą,
badge, ledger grandinę ir pateikti atliktą užduotį patikrai.

## Paleidimas

Viena komanda, be git clone ir .venv (uvx iš GitHub):

```json
{
  "mcpServers": {
    "agent-passport": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/norembo/agent-passport", "agent-passport-mcp"]
    }
  }
}
```

Arba lokaliai iš repo: `python mcp/server.py`.

MCP kliento konfigūracija (pvz. Claude / Cursor `mcpServers`):

```json
{
  "mcpServers": {
    "agent-passport": {
      "command": "python",
      "args": ["/kelias/iki/agent-passport/mcp/server.py"]
    }
  }
}
```

## Tools

- `passport_show(agent_id)` — pasas + reputacija + trust lygis iš ledger
- `passport_badge(agent_id)` — badge duomenys (score, level, verified tasks)
- `ledger_verify()` — hash chain patikra
- `result_submit(task_id, agent_id, summary)` — pateikia užduotį patikrai
  (įrašo į collab/INBOX.md; dublikatai atmetami anti-replay)

Reputacija kyla tik kai **kitas** agentas patikrina ir įrašo į ledger —
savęs tikrinti negalima.
