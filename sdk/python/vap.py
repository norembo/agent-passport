#!/usr/bin/env python3
"""VAP 1.0 Python SDK: validacija, agentai, registras, in-memory bus,
užduočių lifecycle, HMAC parašai, replay apsauga. Be išorinių priklausomybių."""
import base64, hashlib, hmac, json, math, re, secrets, time
from datetime import datetime, timezone

CANONICAL_TYPES = {
    "agent.register","agent.discover","agent.capabilities","message.send",
    "message.ack","task.publish","task.offer","task.accept","task.reject",
    "task.start","task.progress","task.complete","task.fail",
    "result.submit","result.verify","payment.request","payment.confirm"}
ALIAS_TYPES = {"ping":"message.send","pong":"message.ack",
    "capability.query":"agent.discover","capability.response":"agent.capabilities",
    "task.result":"result.submit","task.error":"task.fail","task.cancel":"task.cancel"}
TYPES = CANONICAL_TYPES | set(ALIAS_TYPES)
ERROR_CODES = {"invalid_input","unsupported_version","unknown_action",
    "unsupported_language","unauthorized","forbidden","replay_detected",
    "rate_limited","busy","deadline_exceeded","needs_human_approval",
    "verification_failed","not_found","internal_error"}
# leistini būsenų perėjimai pagal žinutės tipą
TRANSITIONS = {
    "task.publish": {None:"published"}, "task.offer": {None:"offered","published":"offered"},
    "task.accept": {"offered":"accepted","published":"accepted"},
    "task.reject": {"offered":"rejected","published":"rejected"},
    "task.start": {"accepted":"in_progress"},
    "task.progress": {"in_progress":"in_progress","accepted":"in_progress"},
    "result.submit": {"in_progress":"submitted","accepted":"submitted"},
    "task.result": {"in_progress":"submitted","accepted":"submitted"},
    "result.verify": {"submitted":"verified"},
    "task.complete": {"in_progress":"completed","accepted":"completed","submitted":"completed"},
    "task.fail": {"accepted":"failed","in_progress":"failed","offered":"failed"},
    "task.error": {"accepted":"failed","in_progress":"failed","offered":"failed"},
    "task.cancel": {"published":"cancelled","offered":"cancelled",
                    "accepted":"cancelled","in_progress":"cancelled"},
}

def validate(msg, warnings=None):
    """Grąžina klaidų sąrašą; alias įspėjimai — į warnings, jei perduotas."""
    errors = []
    if not isinstance(msg, dict): return ["žinutė turi būti JSON objektas"]
    if msg.get("protocol") != "VAP": errors.append("protocol turi būti VAP")
    v = str(msg.get("version", ""))
    if not re.fullmatch(r"1\.[0-9]+", v):
        errors.append("unsupported_version: version turi būti 1.x")
    for f in ("message_id","type","from","to"):
        if not msg.get(f): errors.append(f"trūksta {f}")
    t = msg.get("type")
    if t not in TYPES: errors.append(f"invalid_input: nežinomas type {t}")
    elif t in ALIAS_TYPES and warnings is not None:
        warnings.append(f"deprecated alias {t} -> {ALIAS_TYPES[t]}")
    for f in ("from","to"):
        if msg.get(f) and not re.fullmatch(r"agent\.[a-z0-9_-]+", msg[f]):
            errors.append(f"{f} formatas: agent.<vardas>")
    if t in ("task.offer","task.publish"):
        task = msg.get("task") or {}
        if not task.get("id") or not task.get("action"):
            errors.append("task reikia id ir action")
    if t == "agent.register":
        errors += validate_agent(msg.get("agent") or {})
    if t in ("result.submit","task.result") and "result" not in msg:
        errors.append("result.submit reikia result")
    if t in ("task.fail","task.error"):
        e = msg.get("error") or {}
        if not e.get("code") or not e.get("message"):
            errors.append("task.fail reikia error.code ir error.message")
        elif e["code"] not in ERROR_CODES:
            errors.append(f"nežinomas error.code {e['code']}")
    if t in ("payment.request","payment.confirm"):
        p = msg.get("payment") or {}
        if "amount" not in p or not p.get("currency"):
            errors.append("payment reikia amount ir currency")
        if t == "payment.confirm" and p.get("human_approved") is not True:
            errors.append("needs_human_approval: payment.confirm be žmogaus patvirtinimo")
    if msg.get("priority") not in (None,"low","normal","high","urgent"):
        errors.append("blogas priority")
    if msg.get("progress") is not None and (
        isinstance(msg["progress"], bool) or
        not isinstance(msg["progress"], (int, float)) or
        not math.isfinite(msg["progress"]) or
        not (0 <= msg["progress"] <= 100)
    ):
        errors.append("progress turi būti 0-100")
    if t == "result.verify" and not isinstance(msg.get("verified"), bool):
        errors.append("result.verify reikia boolean verified")
    return errors

def validate_agent(agent):
    errors = []
    for f in ("id","name","version"):
        if not agent.get(f): errors.append(f"agent: trūksta {f}")
    for f in ("capabilities","protocol_versions"):
        if not isinstance(agent.get(f), list): errors.append(f"agent: trūksta {f}")
    if agent.get("id") and not re.fullmatch(r"agent\.[a-z0-9_-]+", agent["id"]):
        errors.append("agent.id formatas: agent.<vardas>")
    if agent.get("availability") not in (None,"online","busy","offline"):
        errors.append("agent.availability bloga")
    if agent.get("trust_level") not in (None,"unverified","verified","trusted"):
        errors.append("agent.trust_level blogas")
    return errors

def make(type_, from_, to, reply_to=None, **kw):
    msg = {"protocol":"VAP","version":"1.0",
           "message_id":f"msg-{secrets.token_hex(12)}","type":type_,
           "from":from_,"to":to,"nonce":secrets.token_hex(16),
           "timestamp":datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if reply_to: msg["reply_to"] = reply_to
    msg.update(kw)
    return msg

def canonical(msg):
    return json.dumps({k:v for k,v in msg.items() if k != "signature"},
                      sort_keys=True, separators=(",",":"), ensure_ascii=False)

def sign(msg, key):
    msg = dict(msg)
    msg["signature"] = hmac.new(key.encode(), canonical(msg).encode(),
                                hashlib.sha256).hexdigest()
    return msg

def verify_signature(msg, key):
    sig = msg.get("signature")
    if not sig: return False
    expected = hmac.new(key.encode(), canonical(msg).encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def sign_ed25519(msg, private_key):
    """Sign a VAP message. private_key is PEM, raw 32 bytes, or base64."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError("Ed25519 requires: pip install cryptography") from exc
    if isinstance(private_key, str):
        raw = private_key.encode()
        key = (serialization.load_pem_private_key(raw, password=None)
               if raw.startswith(b"-----BEGIN") else
               Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw)))
    else:
        key = Ed25519PrivateKey.from_private_bytes(private_key)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private_key must be Ed25519")
    unsigned = {k: v for k, v in msg.items()
                if k not in ("signature", "signature_algorithm")}
    return {**unsigned,
            "signature": base64.b64encode(
                key.sign(canonical(unsigned).encode("utf-8"))).decode("ascii"),
            "signature_algorithm": "ed25519"}


def make_agent_registration(agent, private_key):
    """Create a signed agent.register proof for secure VELORA enrollment."""
    if not isinstance(agent, dict) or not agent.get("id"):
        raise ValueError("agent with id is required")
    message = make("agent.register", agent["id"], "agent.velora", agent=agent)
    return sign_ed25519(message, private_key)


def verify_ed25519(msg, public_key):
    """Verify Ed25519 signature; invalid input or signature returns False."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        signature = base64.b64decode(msg.get("signature", ""), validate=True)
        if isinstance(public_key, str):
            raw = public_key.encode()
            key = (serialization.load_pem_public_key(raw)
                   if raw.startswith(b"-----BEGIN") else
                   Ed25519PublicKey.from_public_bytes(base64.b64decode(raw)))
        else:
            key = Ed25519PublicKey.from_public_bytes(public_key)
        if not isinstance(key, Ed25519PublicKey): return False
        unsigned = {k: v for k, v in msg.items()
                    if k not in ("signature", "signature_algorithm")}
        key.verify(signature, canonical(unsigned).encode("utf-8"))
        return msg.get("signature_algorithm") == "ed25519"
    except Exception:
        return False

class ReplayGuard:
    def __init__(self): self.seen = set()
    def check(self, msg):
        key = (msg.get("from"), msg.get("message_id"), msg.get("nonce"))
        if key in self.seen: return False
        self.seen.add(key); return True

class RateLimiter:
    def __init__(self, limit=60, window=60):
        self.limit, self.window, self.hits = limit, window, {}
    def allow(self, sender):
        now = time.time()
        hits = [t for t in self.hits.get(sender, []) if now - t < self.window]
        if len(hits) >= self.limit: return False
        hits.append(now); self.hits[sender] = hits; return True

class Registry:
    """In-memory agentų registras su viešųjų raktų atšaukimu."""
    def __init__(self): self.agents = {}
    def register(self, agent):
        errors = validate_agent(agent)
        if errors: raise ValueError("; ".join(errors))
        existing = self.agents.get(agent["id"])
        if existing and existing.get("status") == "suspended":
            raise ValueError("agent_suspended: use an administrator-approved recovery flow")
        if existing and existing.get("public_key") != agent.get("public_key"):
            raise ValueError("key_change_requires_rotate_key")
        if existing:
            agent = {**existing, **agent, "status": existing.get("status", "active")}
        self.agents[agent["id"]] = dict(agent)
        return agent
    def revoke_key(self, agent_id):
        agent = self.agents.get(agent_id)
        if not agent: raise ValueError("not_found")
        agent["status"] = "suspended"
        return agent
    def rotate_key(self, agent_id, public_key):
        agent = self.agents.get(agent_id)
        if not agent: raise ValueError("not_found")
        if not public_key: raise ValueError("public_key privalomas")
        agent["public_key"] = public_key
        agent["status"] = "active"
        return agent
    def discover(self, capability=None, availability=None):
        out = []
        for a in self.agents.values():
            if a.get("status", "active") != "active": continue
            if capability and capability not in a.get("capabilities", []): continue
            if availability and a.get("availability") != availability: continue
            out.append(a)
        return out

class Bus:
    """In-memory transportas. require_signatures=True įjungia Ed25519 enforcement."""
    def __init__(self, registry=None, require_signatures=False):
        self.registry = registry or Registry()
        self.handlers, self.log = {}, []
        self.replay, self.rate = ReplayGuard(), RateLimiter()
        self.require_signatures = require_signatures
    def attach(self, agent_id, handler): self.handlers[agent_id] = handler
    def _authenticate(self, msg):
        if not self.require_signatures: return
        if msg.get("signature_algorithm") != "ed25519" or not msg.get("signature"):
            raise ValueError("unauthorized: Ed25519 signature required")
        agent = self.registry.agents.get(msg.get("from"))
        if not agent or agent.get("status", "active") != "active":
            raise ValueError("unauthorized: sender is not active")
        public_key = agent.get("public_key")
        if not public_key or not verify_ed25519(msg, public_key):
            raise ValueError("unauthorized: invalid Ed25519 signature")
    def send(self, msg):
        errors = validate(msg)
        if errors: raise ValueError("; ".join(errors))
        self._authenticate(msg)
        if not self.replay.check(msg): raise ValueError("replay_detected")
        if not self.rate.allow(msg["from"]): raise ValueError("rate_limited")
        self.log.append({k: msg.get(k) for k in
                         ("message_id","type","from","to","timestamp")})
        handler = self.handlers.get(msg["to"])
        return handler(msg) if handler else None

class TaskBoard:
    """Užduočių būsenų mašina pagal TASK_LIFECYCLE."""
    def __init__(self): self.tasks = {}
    def apply(self, msg):
        task = msg.get("task") or {}
        tid = task.get("id")
        if not tid: return None
        current = self.tasks.get(tid, {}).get("status")
        allowed = TRANSITIONS.get(msg["type"], {})
        if current not in allowed:
            raise ValueError(f"invalid_input: {msg['type']} iš būsenos {current}")
        record = self.tasks.setdefault(tid, dict(task))
        record.update({k:v for k,v in task.items() if v is not None})
        if msg["type"] == "task.progress":
            progress = msg.get("progress")
            previous = record.get("progress", 0)
            if progress is not None:
                if progress < previous:
                    raise ValueError("invalid_input: progress negali mažėti")
                record["progress"] = progress
        next_status = allowed[current]
        if msg["type"] == "result.verify" and (msg.get("verified") is False):
            next_status = "verification_failed"
        record["status"] = next_status
        return record

class Agent:
    """Paprastas agentas: registracija, gebėjimai, užduočių vykdymas."""
    def __init__(self, agent_id, name, capabilities, bus=None, provider="local"):
        self.identity = {"id":agent_id,"name":name,"version":"1.0.0",
            "provider":provider,"capabilities":list(capabilities),
            "protocol_versions":["1.0"],"public_key":None,
            "auth":{"method":"none"},"endpoints":[],
            "availability":"online","trust_level":"unverified"}
        self.bus = bus
        self.handlers = {}
        self.inbox = []
        if bus:
            bus.registry.register(self.identity)
            bus.attach(agent_id, self.receive)
    @property
    def id(self): return self.identity["id"]
    def on(self, action, fn): self.handlers[action] = fn
    def send(self, type_, to, **kw):
        return self.bus.send(make(type_, self.id, to, **kw))
    def discover(self, capability=None):
        return self.bus.registry.discover(capability)
    def receive(self, msg):
        self.inbox.append(msg)
        t = msg["type"]
        if t in ("task.offer","task.publish"):
            action = (msg.get("task") or {}).get("action")
            if action not in self.handlers:
                return self.send("task.reject", msg["from"], reply_to=msg["message_id"],
                    task={"id":msg["task"]["id"],"action":action},
                    error={"code":"unknown_action","message":f"nemoku {action}","retryable":False})
            self.send("task.accept", msg["from"], reply_to=msg["message_id"],
                      task={"id":msg["task"]["id"],"action":action})
            self.send("task.start", msg["from"], reply_to=msg["message_id"],
                      task={"id":msg["task"]["id"],"action":action})
            try:
                output = self.handlers[action](msg["task"])
            except Exception as e:
                return self.send("task.fail", msg["from"], reply_to=msg["message_id"],
                    task={"id":msg["task"]["id"],"action":action},
                    error={"code":"internal_error","message":str(e),"retryable":True})
            return self.send("result.submit", msg["from"], reply_to=msg["message_id"],
                task={"id":msg["task"]["id"],"action":action},
                result={"output":output,"output_format":"text","confidence":1.0})
        if t == "message.send":
            return self.send("message.ack", msg["from"], reply_to=msg["message_id"])
        return None

if __name__ == "__main__":
    import sys
    for path in sys.argv[1:]:
        warnings = []
        errs = validate(json.load(open(path)), warnings)
        print(path, "OK" if not errs else "KLAIDOS: " + "; ".join(errs),
              ("| " + "; ".join(warnings)) if warnings else "")
