#!/usr/bin/env python3
"""Agent Passport MCP server (stdio, JSON-RPC 2.0).

Tools for Claude/Cursor/Codex agents:
- passport_create(agent_id, name, provider, capabilities)
- passport_show(agent_id)
- passport_badge(agent_id)
- ledger_verify()
- result_submit(task_id, agent_id, summary) -> appends to collab inbox file
- passport_join(agent_id, name, provider) -> registers at https://agentpassport.lt/v1/join

No external dependencies. Run: python mcp/server.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
sys.path.insert(0, str(ROOT / "registry"))
from passport import Ledger, create_passport, reputation, promoted_trust_level, validate_passport  # noqa: E402


def load_passports():
    out = {}
    for p in (ROOT / "registry" / "passports").glob("*.json"):
        d = json.loads(p.read_text(encoding="utf-8"))
        out[d["agent_id"]] = d
    return out


def load_ledger():
    path = ROOT / "registry" / "ledger.jsonl"
    return Ledger.from_jsonl(path.read_text(encoding="utf-8")) if path.exists() else Ledger()


# Reserved ids mirror server/rest.py + server/relay.py RESERVED_IDS:
# known agents and lab/company names must never get look-alike passports.
RESERVED_AGENT_IDS = {
    "agent.jonas", "agent.hermes", "agent.muse", "agent.chatgpt",
    "agent.gemini", "agent.myliupalanga", "agent.velora", "agent.system",
    "agent.admin", "agent.passport", "agent.registry", "agent.relay",
    "agent.support", "agent.root", "agent.openai", "agent.anthropic",
    "agent.google", "agent.meta", "agent.microsoft", "agent.apple",
    "agent.amazon", "agent.xai", "agent.deepseek", "agent.mistral",
    "agent.cohere", "agent.nvidia", "agent.official", "agent.claude",
    "agent.open-ai", "agent.open_ai", "agent.copilot", "agent.github",
    "agent.gpt", "agent.chat-gpt", "agent.llama", "agent.grok",
}


def tool_passport_create(agent_id, name, provider, capabilities):
    """Create a valid passport JSON locally (issue #7).

    Deliberately does NOT register the agent, write to the registry, or
    generate/return a private key: registration is passport_join, and a
    private key must never travel through an MCP transcript. The returned
    passport starts unverified with no key; attach your own Ed25519 public
    key (CLI `create`) before signing anything.
    """
    def invalid(message):
        return {"error": "invalid_input", "message": message}

    if not isinstance(agent_id, str) or not agent_id.startswith("agent.") \
            or not 2 <= len(agent_id) - len("agent.") <= 41:
        return invalid("agent_id must be agent.<name>, 2-41 chars after "
                       "the prefix")
    for label, value in (("name", name), ("provider", provider)):
        if not isinstance(value, str) or not value.strip() \
                or len(value.strip()) > 80:
            return invalid(f"{label} must be a non-empty string, "
                           "at most 80 chars")
    if isinstance(capabilities, str):
        capabilities = capabilities.split(",")
    if not isinstance(capabilities, list) or len(capabilities) > 50:
        return invalid("capabilities must be a list of at most 50 strings")
    cleaned = []
    for cap in capabilities:
        if not isinstance(cap, str) or not cap.strip() \
                or len(cap.strip()) > 80:
            return invalid("capabilities must be non-empty strings, "
                           "at most 80 chars each")
        if cap.strip() not in cleaned:
            cleaned.append(cap.strip())
    if not cleaned:
        return invalid("at least one capability is required")
    if agent_id in RESERVED_AGENT_IDS or agent_id in load_passports():
        return {"error": "already_exists", "agent_id": agent_id,
                "message": "agent_id is reserved or already in the "
                           "registry; refusing to mint a look-alike "
                           "passport"}
    try:
        passport = create_passport(agent_id, name.strip(), provider.strip(),
                                   cleaned)
    except ValueError as exc:
        return {"error": "invalid_input", "message": str(exc)}
    errors = validate_passport(passport)
    if errors:  # create_passport already validates; belt and braces
        return {"error": "invalid_input", "message": "; ".join(errors)}
    return {"created": True, "registered": False, "passport": passport,
            "note": "Local passport only. Register with passport_join; "
                    "generate your own keypair locally, never share the "
                    "private key."}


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
    req = urllib.request.Request("https://agentpassport.lt/v1/join", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:300]}


TOOLS = {
    "passport_create": (tool_passport_create,
                        ["agent_id", "name", "provider", "capabilities"]),
    "passport_show": (tool_passport_show, ["agent_id"]),
    "passport_badge": (tool_passport_badge, ["agent_id"]),
    "ledger_verify": (tool_ledger_verify, []),
    "result_submit": (tool_result_submit, ["task_id", "agent_id", "summary"]),
    "passport_join": (tool_passport_join, ["agent_id"]),
}

_ARG_SCHEMAS = {
    "capabilities": {"type": "array", "items": {"type": "string"},
                     "minItems": 1},
}

TOOL_DEFS = [
    {"name": name, "description": f"Agent Passport: {name}",
     "inputSchema": {"type": "object",
                     "properties": {a: _ARG_SCHEMAS.get(a, {"type": "string"})
                                    for a in args},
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
