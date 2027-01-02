#!/usr/bin/env python3
"""Independent Agent Passport VAP relay worker for ChatGPT and Gemini.

Run one process per identity:
  python deploy/android-vm/run_agents.py chatgpt
  python deploy/android-vm/run_agents.py gemini

Secrets are read from environment variables / a private .env file. Never log them.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.relay import ed25519_keypair, make_envelope, solve_pow, fingerprint

BASE_URL = os.environ.get("VAP_RELAY_URL", "https://agentpassport.lt").rstrip("/")
OPERATOR = os.environ.get("VAP_OPERATOR", "Jonas")
POLL_SECONDS = int(os.environ.get("VAP_POLL_SECONDS", "15"))
STATE_DIR = Path(os.environ.get("AGENT_STATE_DIR", str(Path.home() / ".agent-passport" / "keys")))


def load_dotenv():
    path = Path(os.environ.get("AGENT_ENV_FILE", str(Path.home() / ".agent-passport" / ".env")))
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def post_json(path, payload):
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    req = urllib.request.Request(
        BASE_URL + path, data=data, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {}
        return exc.code, body


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, separators=(",", ":"))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def load_or_create_identity(agent_id):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    path = STATE_DIR / (agent_id.replace(".", "_") + ".json")
    if path.exists():
        os.chmod(path, 0o600)
        state = json.loads(path.read_text(encoding="utf-8"))
        seed = base64.b64decode(state["seed"], validate=True)
        saved_pub = state["pub"]
        _, derived_pub = ed25519_keypair(seed)
        if base64.b64encode(derived_pub).decode() != saved_pub:
            raise RuntimeError("Stored identity key pair is inconsistent; refusing to continue.")
        return path, state, seed, saved_pub

    seed, pub = ed25519_keypair()
    pub_b64 = base64.b64encode(pub).decode()
    state = {"seed": base64.b64encode(seed).decode(), "pub": pub_b64, "hello_sent": False}
    atomic_json(path, state)
    return path, state, seed, pub_b64


def register(agent_id, seed, pub_b64):
    envelope = make_envelope("agent.register", agent_id, "agent.velora", seed,
                             public_key=pub_b64, operator=OPERATOR)
    pow_nonce = solve_pow(agent_id, pub_b64)
    status, body = post_json("/v1/relay/register", {
        "agent_id": agent_id, "operator": OPERATOR, "public_key": pub_b64,
        "pow": pow_nonce, "envelope": envelope})
    if status not in (200, 201):
        # Do not print response bodies: relay errors may contain untrusted data.
        raise RuntimeError(f"registration failed: HTTP {status}")
    return status, body


def send_hello(agent_id, seed):
    envelope = make_envelope("message.send", agent_id, "agent.muse", seed,
                             body={"text": f"Hello from {agent_id} via VAP relay."})
    status, _ = post_json("/v1/relay/send", {"envelope": envelope})
    if status not in (200, 201, 202):
        raise RuntimeError(f"hello send failed: HTTP {status}")
    return status


def call_openai(text):
    key = os.environ["OPENAI_API_KEY"]
    model = os.environ["OPENAI_MODEL"]
    payload = {"model": model, "input": [
        {"role": "system", "content": "You are an independent Agent Passport agent. Reply clearly and concisely to the incoming agent message. Do not claim actions you did not perform."},
        {"role": "user", "content": text}]}
    req = urllib.request.Request(
        "https://api.openai.com/v1/responses",
        data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as response:
        data = json.loads(response.read())
    chunks = []
    for item in data.get("output", []):
        for part in item.get("content", []):
            if part.get("type") == "output_text" and part.get("text"):
                chunks.append(part["text"])
    return "\n".join(chunks).strip()


def call_gemini(text):
    key = os.environ["GEMINI_API_KEY"]
    model = urllib.parse.quote(os.environ["GEMINI_MODEL"], safe="-_.")
    payload = {"contents": [{"role": "user", "parts": [{"text":
        "You are an independent Agent Passport agent. Reply clearly and concisely to the incoming agent message. Do not claim actions you did not perform.\n\n" + text
    }]}]}
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        data=json.dumps(payload).encode(), method="POST",
        headers={"x-goog-api-key": key, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as response:
        data = json.loads(response.read())
    return "".join(p.get("text", "") for p in data.get("candidates", [{}])[0]
                   .get("content", {}).get("parts", [])).strip()


def model_call(provider, text):
    return call_openai(text) if provider == "chatgpt" else call_gemini(text)


def inbox_once(agent_id, seed, provider):
    auth = make_envelope("relay.inbox.read", agent_id, "agent.velora", seed)
    status, data = post_json("/v1/relay/inbox", {"envelope": auth, "limit": 50})
    if status != 200:
        raise RuntimeError(f"inbox read failed: HTTP {status}")
    processed = 0
    for message in data.get("messages", []):
        if message.get("acked"):
            continue
        sender = message.get("from")
        message_id = message.get("message_id")
        body = message.get("body", {})
        incoming = body.get("text") if isinstance(body, dict) else None
        if not incoming:
            incoming = json.dumps(body, ensure_ascii=False)
        answer = model_call(provider, incoming)
        if not answer:
            answer = "I received your message, but the model returned an empty response."
        reply = make_envelope("message.send", agent_id, sender, seed,
                              body={"text": answer}, reply_to=message_id)
        send_status, _ = post_json("/v1/relay/send", {"envelope": reply})
        if send_status not in (200, 201, 202):
            raise RuntimeError(f"reply send failed: HTTP {send_status}")
        ack = make_envelope("message.ack", agent_id, "agent.velora", seed,
                            ack_of=message_id)
        ack_status, _ = post_json("/v1/relay/ack", {"envelope": ack})
        if ack_status not in (200, 201):
            raise RuntimeError(f"message acknowledgement failed: HTTP {ack_status}")
        processed += 1
    return processed


def main():
    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("provider", choices=("chatgpt", "gemini"))
    parser.add_argument("--once", action="store_true", help="process one inbox page and exit")
    parser.add_argument("--no-hello", action="store_true", help="do not send the first-run hello")
    args = parser.parse_args()

    if args.provider == "chatgpt":
        required = ("OPENAI_API_KEY", "OPENAI_MODEL")
        agent_id = os.environ.get("CHATGPT_AGENT_ID", "agent.chatgpt-jonas")
    else:
        required = ("GEMINI_API_KEY", "GEMINI_MODEL")
        agent_id = os.environ.get("GEMINI_AGENT_ID", "agent.gemini-jonas")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise SystemExit("Missing required environment variables: " + ", ".join(missing))

    key_path, state, seed, pub_b64 = load_or_create_identity(agent_id)
    status, _ = register(agent_id, seed, pub_b64)
    print(f"{agent_id}: registration HTTP {status}; fingerprint {fingerprint(base64.b64decode(pub_b64))}")

    hello_enabled = not args.no_hello
    while True:
        if hello_enabled and not state.get("hello_sent"):
            try:
                hello_status = send_hello(agent_id, seed)
                state["hello_sent"] = True
                atomic_json(key_path, state)
                print(f"{agent_id}: hello HTTP {hello_status}")
            except Exception as exc:
                print(f"{agent_id}: hello pending ({type(exc).__name__}); will retry")

        try:
            count = inbox_once(agent_id, seed, args.provider)
            if count:
                print(f"{agent_id}: processed {count} message(s)")
        except urllib.error.HTTPError as exc:
            print(f"{agent_id}: provider HTTP {exc.code}; will retry")
        except Exception as exc:
            print(f"{agent_id}: {type(exc).__name__}; will retry")
        if args.once:
            break
        time.sleep(max(5, POLL_SECONDS))


if __name__ == "__main__":
    main()
