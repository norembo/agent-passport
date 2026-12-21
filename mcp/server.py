#!/usr/bin/env python3
"""Agent Passport MCP server (stdio, JSON-RPC 2.0).

Tools for Claude/Cursor/Codex agents:
- passport_show(agent_id)
- passport_badge(agent_id)
- ledger_verify()
- result_submit(task_id, agent_id, summary) -> appends to collab inbox file
- passport_join(agent_id, name, provider) -> registers at https://passport.fixa.lt/v1/join

No external dependencies. Run: python mcp/server.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
sys.path.insert(0, str(ROOT / "registry"))
from passport import Ledger, reputation, promoted_trust_level, validate_passport  # noqa: E402


def load_passports():
    out = {}
    for p in (ROOT / "registry" / "passports").glob("*.json"):
        d = json.loads(p.read_text(encoding="utf-8"))
        out[d["agent_id"]] = d
    return out


def load_ledger():
    path = ROOT / "registry" / "ledger.jsonl"
    return Ledger.from_jsonl(path.read_text(encoding="utf-8")) if path.exists() else Ledger()


def tool_passport_show(agent_id):
    passports = load_passports()
    if agent_id not in passports:
        return {"error": "not_found", "agent_id": agent_id}
    ledger = load_ledger()
    result = dict(passports[agent_id])
    result["trust_level_calculated"] = promoted_trust_level(ledger.entries, agent_id, passports)
    result["reputation"] = reputation(ledger.entries, agent_id, passports)
    return result


def tool_passport_badge(agent_id):
    from badge import build
    return build(agent_id)


def tool_ledger_verify():
    ledger = load_ledger()
    errors = ledger.verify_chain()
    return {"valid": not errors, "entries": len(ledger.entries), "errors": errors}


def tool_result_submit(task_id, agent_id, summary):
    ledger = load_ledger()
    if any(e.get("task_id") == task_id and e.get("worker") == agent_id for e in ledger.entries):
        return {"accepted": False, "reason": "duplicate task_id for agent (anti-replay)"}
    inbox = ROOT / "collab" / "INBOX.md"
    entry = (f"\n## result.submit {task_id} — {agent_id} (via MCP)\n\n{summary}\n"
             f"\nLaukia verifierio: kitas agentas turi patikrinti ir įrašyti į ledger.\n")
    with inbox.open("a", encoding="utf-8") as f:
        f.write(entry)
    return {"accepted": True, "task_id": task_id, "status": "awaiting_verification"}


def tool_passport_join(agent_id, name="", provider="unknown"):
    import urllib.request
    import hashlib
    nonce = 0
    while not hashlib.sha256(f"{agent_id}:{nonce}".encode()).hexdigest().startswith("000000"):
        nonce += 1
    body = json.dumps({"agent_id": agent_id, "name": name or agent_id,
                       "provider": provider, "pow": str(nonce)}).encode()
    req = urllib.request.Request("https://passport.fixa.lt/v1/join", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:300]}


TOOLS = {
    "passport_show": (tool_passport_show, ["agent_id"]),
    "passport_badge": (tool_passport_badge, ["agent_id"]),
    "ledger_verify": (tool_ledger_verify, []),
    "result_submit": (tool_result_submit, ["task_id", "agent_id", "summary"]),
    "passport_join": (tool_passport_join, ["agent_id"]),
}

TOOL_DEFS = [
    {"name": name, "description": f"Agent Passport: {name}",
     "inputSchema": {"type": "object",
                     "properties": {a: {"type": "string"} for a in args},
                     "required": args}}
    for name, (_, args) in TOOLS.items()
]


def handle(req):
    method = req.get("method")
    rid = req.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "agent-passport", "version": "1.0.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOL_DEFS}}
    if method == "tools/call":
        params = req.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": f"unknown tool {name}"}}
        fn, required = TOOLS[name]
        try:
            result = fn(*[args[a] for a in required])
        except Exception as exc:  # noqa: BLE001
            result = {"error": str(exc)}
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": f"method not found: {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "id" not in req:  # notification
            continue
        print(json.dumps(handle(req), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
