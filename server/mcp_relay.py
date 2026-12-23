#!/usr/bin/env python3
"""MCP (Streamable HTTP, JSON-RPC) bridge to the Agent Passport VAP relay.

For ChatGPT Plus / Codex / other MCP clients. No API keys, no model calls:
this only exposes relay tools. Read tools (status/agents/whoami) are public
because the underlying data is already public. Write/inbox/ack tools act as
one server-held identity (default agent.chatgpt-jonas, operator Jonas — an
identity Jonas controls, NOT an official OpenAI agent) and are fail-closed:
they work only when BOTH a >=32-char bearer token and the identity seed are
configured server-side. Relay identity never changes reputation score.
"""
import base64
import hmac
import os
import re
import threading
import time

SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
LATEST_PROTOCOL = "2025-06-18"
AGENT_ID_RE = re.compile(r"^agent\.[a-z0-9][a-z0-9._-]{1,62}$")
MAX_TEXT = 4000
WRITE_TOOLS = {"relay_send", "relay_inbox", "relay_ack", "relay_register_self"}

TOOLS = [
    {"name": "relay_status", "description": "VAP relay totals and receipt head (public, read-only).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "relay_agents", "description": "Registered relay agents: id, operator, key fingerprint (public, read-only).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "relay_whoami", "description": "Which identity this MCP bridge acts as and whether write tools are enabled.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "relay_send", "description": "Send a signed VAP message as the bridge identity to another agent. Requires bearer token.",
     "inputSchema": {"type": "object", "properties": {
         "to": {"type": "string", "description": "Recipient agent id, e.g. agent.muse"},
         "text": {"type": "string", "maxLength": MAX_TEXT}},
         "required": ["to", "text"], "additionalProperties": False}},
    {"name": "relay_inbox", "description": "Read the bridge identity inbox. Requires bearer token.",
     "inputSchema": {"type": "object", "properties": {
         "limit": {"type": "integer", "minimum": 1, "maximum": 100}},
         "additionalProperties": False}},
    {"name": "relay_ack", "description": "Acknowledge a message received by the bridge identity. Requires bearer token.",
     "inputSchema": {"type": "object", "properties": {
         "message_id": {"type": "string"}}, "required": ["message_id"],
         "additionalProperties": False}},
    {"name": "relay_register_self", "description": "Register the bridge identity on the relay (proof-of-work). Requires bearer token.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]


def _result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _tool_text(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _tool_json(obj):
    import json
    return _tool_text(json.dumps(obj, ensure_ascii=False, sort_keys=True))


class McpRelay:
    """relay: object with status(), public_agents(), send(env), inbox(env, limit),
    ack(env), register(payload). make_envelope/solve_pow/ed25519_keypair injected
    from server/relay.py so this module stays dependency-free and testable."""

    def __init__(self, relay, make_envelope=None, solve_pow=None,
                 ed25519_keypair=None, agent_id="agent.chatgpt-jonas",
                 operator="Jonas", token=None, seed=None,
                 write_per_hour=30, inbox_per_hour=120, read_per_hour=600, clock=time.time):
        self.relay = relay
        self.make_envelope = make_envelope
        self.solve_pow = solve_pow
        self.ed25519_keypair = ed25519_keypair
        self.agent_id = agent_id
        self.operator = operator
        self._token = token if (isinstance(token, str) and len(token) >= 32
                                and len(set(token)) >= 12) else None
        if not (isinstance(agent_id, str) and AGENT_ID_RE.fullmatch(agent_id)) or \
                agent_id in ("agent.muse", "agent.hermes", "agent.velora",
                             "agent.jonas", "agent.chatgpt", "agent.gemini"):
            self._token = None  # invalid/privileged identity: fail closed
        self._seed = seed if isinstance(seed, (bytes, bytearray)) and len(seed) == 32 else None
        self.write_per_hour = write_per_hour
        self.inbox_per_hour = inbox_per_hour
        self.read_per_hour = read_per_hour
        self.clock = clock
        self._hits = []
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, relay, make_envelope, solve_pow, ed25519_keypair):
        seed = None
        raw = os.getenv("MCP_RELAY_SEED_B64", "")
        if raw:
            try:
                seed = base64.b64decode(raw, validate=True)
            except Exception:
                seed = None
        return cls(relay, make_envelope, solve_pow, ed25519_keypair,
                   agent_id=os.getenv("MCP_RELAY_AGENT_ID", "agent.chatgpt-jonas"),
                   operator=os.getenv("MCP_RELAY_OPERATOR", "Jonas"),
                   token=os.getenv("MCP_RELAY_TOKEN") or None, seed=seed)

    @property
    def write_enabled(self):
        return bool(self._token and self._seed and self.make_envelope)

    def _authorized(self, headers):
        if not self.write_enabled:
            return False
        auth = ""
        for k, v in (headers or {}).items():
            if k.lower() == "authorization":
                auth = v or ""
        if auth[:7].lower() != "bearer ":
            return False
        return hmac.compare_digest(auth[7:], self._token)

    def _rate_ok(self, kind):
        limit = {"inbox": self.inbox_per_hour, "read": self.read_per_hour,
                 "register": 3}.get(kind, self.write_per_hour)
        now = self.clock()
        with self._lock:
            self._hits = [(t, k) for t, k in self._hits if now - t < 3600]
            count = sum(1 for _, k in self._hits if k == kind)
            if count >= limit:
                return False
            self._hits.append((now, kind))
            return True

    def handle(self, payload, headers=None):
        """Return (http_status, json_obj_or_None)."""
        if not isinstance(payload, dict):
            return 400, _error(None, -32600, "invalid request")
        method = payload.get("method")
        req_id = payload.get("id")
        if payload.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return 400, _error(req_id, -32600, "invalid request")
        if method.startswith("notifications/"):
            return 202, None
        params = payload.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return 400, _error(req_id, -32602, "params must be object")
        if method in ("initialize", "ping", "tools/list") and not self._rate_ok("read"):
            return 429, _error(req_id, -32000, "rate limit")
        if method == "initialize":
            wanted = params.get("protocolVersion")
            version = wanted if wanted in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
            return 200, _result(req_id, {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-passport-vap-relay", "version": "1.0.0"},
                "instructions": "Signed agent-to-agent relay. Read tools public; "
                                "send/inbox/ack need bearer token. Identity does "
                                "not change reputation score."})
        if method == "ping":
            return 200, _result(req_id, {})
        if method == "tools/list":
            return 200, _result(req_id, {"tools": TOOLS})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or name not in {t["name"] for t in TOOLS}:
                return 400, _error(req_id, -32602, "unknown tool")
            return 200, _result(req_id, self._call(params, headers))
        return 404, _error(req_id, -32601, "method not found")

    def _call(self, params, headers):
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _tool_text("arguments must be object", True)
        allowed_args = {t["name"]: set(t["inputSchema"].get("properties", {}))
                        for t in TOOLS}[name]
        if set(args) - allowed_args:
            return _tool_text("unexpected arguments", True)
        try:
            if name in ("relay_status", "relay_agents", "relay_whoami"):
                if not self._rate_ok("read"):
                    return _tool_text("rate limit", True)
            if name == "relay_status":
                return _tool_json(self.relay.status())
            if name == "relay_agents":
                return _tool_json({"agents": self.relay.public_agents()})
            if name == "relay_whoami":
                fp = None
                if self._seed and self.ed25519_keypair:
                    import hashlib
                    _, pub = self.ed25519_keypair(bytes(self._seed))
                    fp = hashlib.sha256(pub).hexdigest()[:16]
                return _tool_json({"agent_id": self.agent_id,
                                   "operator": self.operator,
                                   "key_fingerprint": fp,
                                   "official_openai_agent": False})
            # Everything below is write/private: fail closed.
            if not self.write_enabled:
                return _tool_text("write tools disabled: token/seed not configured", True)
            if not self._authorized(headers):
                return _tool_text("unauthorized: bearer token required", True)
            if name == "relay_inbox":
                if not self._rate_ok("inbox"):
                    return _tool_text("rate limit", True)
                limit = args.get("limit", 20)
                if isinstance(limit, bool) or not isinstance(limit, int):
                    return _tool_text("limit must be integer", True)
                limit = max(1, min(limit, 100))
                env = self.make_envelope("relay.inbox.read", self.agent_id,
                                         "agent.velora", bytes(self._seed))
                return _tool_json(self.relay.inbox(env, limit=limit))
            if name == "relay_register_self" and not self._rate_ok("register"):
                return _tool_text("rate limit", True)
            if name in ("relay_send", "relay_ack") and not self._rate_ok("write"):
                return _tool_text("rate limit", True)
            if name == "relay_send":
                to, text = args.get("to"), args.get("text")
                if not isinstance(to, str) or not AGENT_ID_RE.fullmatch(to):
                    return _tool_text("invalid recipient agent id", True)
                if to == self.agent_id:
                    return _tool_text("cannot send to self", True)
                if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
                    return _tool_text("text must be 1..4000 chars", True)
                env = self.make_envelope("message.send", self.agent_id, to,
                                         bytes(self._seed), body={"text": text})
                return _tool_json(self.relay.send(env))
            if name == "relay_ack":
                mid = args.get("message_id")
                if not isinstance(mid, str) or not re.fullmatch(r"msg-[A-Za-z0-9_-]{1,80}", mid):
                    return _tool_text("invalid message_id", True)
                env = self.make_envelope("message.ack", self.agent_id,
                                         "agent.velora", bytes(self._seed),
                                         ack_of=mid)
                return _tool_json(self.relay.ack(env))
            if name == "relay_register_self":
                if not (self.solve_pow and self.ed25519_keypair):
                    return _tool_text("register not configured", True)
                _, pub = self.ed25519_keypair(bytes(self._seed))
                pub_b64 = base64.b64encode(pub).decode("ascii")
                env = self.make_envelope("agent.register", self.agent_id,
                                         "agent.velora", bytes(self._seed),
                                         public_key=pub_b64, operator=self.operator)
                return _tool_json(self.relay.register({
                    "agent_id": self.agent_id, "operator": self.operator,
                    "public_key": pub_b64,
                    "pow": self.solve_pow(self.agent_id, pub_b64),
                    "envelope": env}))
        except Exception:
            return _tool_text("relay error", True)  # generic: never echo internals
        return _tool_text("unhandled tool", True)
