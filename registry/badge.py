#!/usr/bin/env python3
"""Generate a small reputation badge from verified ledger entries only."""
import argparse
import html
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "passport"))
from passport import Ledger, reputation


def load_passports():
    result = {}
    for path in (ROOT / "registry" / "passports").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        result[data["agent_id"]] = data
    return result


def build(agent_id):
    ledger_path = ROOT / "registry" / "ledger.jsonl"
    ledger = Ledger.from_jsonl(ledger_path.read_text(encoding="utf-8"))
    errors = ledger.verify_chain()
    if errors:
        raise SystemExit("ledger verification failed: " + "; ".join(errors))
    passports = load_passports()
    rep = reputation(ledger.entries, agent_id, passports)
    verified = sum(1 for e in ledger.entries
                   if e.get("type") == "task_outcome"
                   and e.get("worker") == agent_id
                   and e.get("outcome") == "verified")
    return {"schema": "velora.reputation-badge/1",
            "agent_id": agent_id, "level": rep["level"],
            "score": rep["score"], "confidence": rep["confidence"],
            "verified_tasks": verified, "source": "registry/ledger.jsonl"}


def svg(badge):
    label = html.escape(f"VELORA {badge['level']}")
    value = html.escape(f"{badge['verified_tasks']} verified · {badge['score']:.0f}/100")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="260" height="28" role="img" '
            f'aria-label="{label}: {value}"><rect width="260" height="28" rx="4" fill="#24292f"/>'
            f'<rect x="112" width="148" height="28" rx="4" fill="#0969da"/>'
            f'<text x="10" y="18" fill="#fff" font-family="sans-serif" font-size="12">{label}</text>'
            f'<text x="122" y="18" fill="#fff" font-family="sans-serif" font-size="12">{value}</text></svg>')


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("agent_id", nargs="?", default="agent.hermes")
    parser.add_argument("--format", choices=("json", "svg"), default="json")
    args = parser.parse_args()
    badge = build(args.agent_id)
    print(svg(badge) if args.format == "svg" else json.dumps(badge, ensure_ascii=False, indent=2))
