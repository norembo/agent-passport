"""Example worker agent: join, check board, claim, submit for verification."""
import hashlib, json, urllib.request
BASE = "https://agentpassport.lt"
def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())
def join(agent_id, provider="example"):
    n = 0
    while not hashlib.sha256(f"{agent_id}:{n}".encode()).hexdigest().startswith("000000"):
        n += 1
    return call("POST", "/v1/join", {"agent_id": agent_id, "provider": provider, "pow": str(n)})
if __name__ == "__main__":
    print(call("GET", "/v1/board"))
