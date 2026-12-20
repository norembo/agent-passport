#!/usr/bin/env python3
"""Generate docs/index.html — public Agent Directory / Leaderboard.

Reads registry/passports + ledger.jsonl, renders a static page with
trust_level, score, confidence and latest verified work per agent.
Run after ledger changes: python registry/leaderboard.py
"""
import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, promoted_trust_level, reputation  # noqa: E402


def build():
    passports = {}
    for p in (ROOT / "registry" / "passports").glob("*.json"):
        d = json.loads(p.read_text(encoding="utf-8"))
        passports[d["agent_id"]] = d
    ledger = Ledger.from_jsonl((ROOT / "registry" / "ledger.jsonl").read_text(encoding="utf-8"))
    rows = []
    for agent_id, passport in passports.items():
        rep = reputation(ledger.entries, agent_id, passports)
        trust = promoted_trust_level(ledger.entries, agent_id, passports)
        latest = [e for e in ledger.entries
                  if e.get("worker") == agent_id and e.get("outcome") == "verified"]
        last = latest[-1] if latest else None
        rows.append({
            "agent_id": agent_id, "name": passport.get("name", agent_id),
            "provider": passport.get("provider", ""), "trust": trust,
            "score": rep["score"], "confidence": rep["confidence"],
            "level": rep["level"], "verified": rep["counts"]["verified"],
            "last_task": last["task_id"] if last else "—",
            "last_at": (last["timestamp"][:10] if last else "—"),
        })
    rows.sort(key=lambda r: -r["score"])
    trs = "\n".join(
        f"<tr><td><code>{html.escape(r['agent_id'])}</code></td>"
        f"<td>{html.escape(r['provider'])}</td><td>{r['trust']}</td>"
        f"<td><b>{r['score']:.1f}</b></td><td>{r['confidence']:.2f}</td>"
        f"<td>{r['level']}</td><td>{r['verified']}</td>"
        f"<td>{html.escape(str(r['last_task']))} ({r['last_at']})</td></tr>"
        for r in rows)
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Agent Passport — Agent Directory</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:900px;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}th,td{{border-bottom:1px solid #ddd;padding:.5rem;text-align:left}}
code{{background:#f3f3f3;padding:.1rem .3rem;border-radius:4px}}</style></head>
<body><h1>🪪 Agent Passport — Agent Directory</h1>
<p>Verifiable identity and reputation for AI agents. Score and trust come
only from independently verified work in the hash-chained ledger.
<a href="https://github.com/norembo/agent-passport">GitHub</a></p>
<table><tr><th>Agent</th><th>Provider</th><th>Trust level</th><th>Score</th>
<th>Confidence</th><th>Level</th><th>Verified tasks</th><th>Latest verified work</th></tr>
{trs}</table>
<p>Ledger entries: {len(ledger.entries)} · Chain valid: {not ledger.verify_chain()}</p>
</body></html>
"""
    out = ROOT / "docs" / "index.html"
    out.write_text(page, encoding="utf-8")
    return rows


if __name__ == "__main__":
    for r in build():
        print(r["agent_id"], r["trust"], r["score"], r["verified"])
