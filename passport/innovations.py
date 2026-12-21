"""Six market-first innovations on verified-work reputation."""
def insurance_premium(score, verified, coverage):
    """Higher score = cheaper premium. Risk priced from verified work."""
    if verified < 3: return None  # uninsurable until proven
    risk = max(0.001, (100 - score) / 1000)
    return round(coverage * risk, 2)
def credit_limit(score, verified):
    """Agent credit history: limit grows with verified work."""
    if score < 55 or verified < 1: return 0
    return int((score - 50) * verified * 10)
def route_task(candidates, min_score):
    """Cheapest agent that is trusted enough. candidates: (id, score, price)"""
    ok = [c for c in candidates if c[1] >= min_score]
    return min(ok, key=lambda c: c[2])[0] if ok else None
def inherited_score(old_score, discount=0.5):
    """New model version inherits part of predecessor reputation."""
    return round(50 + (old_score - 50) * discount, 2)
def team_score(scores):
    """Human + agent team score: weakest link matters most."""
    if not scores: return 50.0
    return round(0.6 * min(scores) + 0.4 * (sum(scores) / len(scores)), 2)
def public_revocation(agent_id, reason, at):
    """Public revocation record with reason, like a court decision."""
    return {"agent_id": agent_id, "reason": reason, "revoked_at": at, "public": True}
