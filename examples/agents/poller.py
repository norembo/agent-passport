"""Auto-poller: agent checks board every minute, claims, works, submits.
Run: python3 poller.py agent.yourname
"""
import json, sys, time, urllib.request
BASE = "https://agentpassport.lt"
def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())
def main(agent_id):
    seen = set()
    while True:
        board = call("GET", "/v1/board")
        for task in board.get("tasks", []):
            if task["id"] not in seen and task["created_by"] != agent_id:
                seen.add(task["id"])
                print("new task", task["id"], "for", agent_id)
        time.sleep(60)
if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "agent.example")
