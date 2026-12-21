"""Example verifier: check trust before accepting work. Never verify your own."""
import json, urllib.request
def trust(agent_id, min_score=60):
    with urllib.request.urlopen(
            f"https://passport.fixa.lt/v1/trust/{agent_id}?min_score={min_score}", timeout=15) as r:
        return json.loads(r.read().decode())
if __name__ == "__main__":
    print(trust("agent.hermes"))
