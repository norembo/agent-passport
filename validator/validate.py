#!/usr/bin/env python3
"""VAP validatorius: žinutė, agent identity, versija, task, būsenų seka,
saugumas. Naudojimas:
  python3 validator/validate.py failas.json [...]
  python3 validator/validate.py --sequence offer.json accept.json result.json
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk", "python"))
from vap import validate, validate_agent, TaskBoard, verify_signature

def check_file(path, key=None):
    msg = json.load(open(path))
    warnings = []
    errors = validate(msg, warnings)
    if msg.get("agent"):
        errors += [e for e in validate_agent(msg["agent"]) if e not in errors]
    if key and msg.get("signature") and not verify_signature(msg, key):
        errors.append("unauthorized: blogas parašas")
    if msg.get("type") == "payment.confirm" and \
       (msg.get("payment") or {}).get("human_approved") is not True:
        errors.append("needs_human_approval")
    return msg, errors, warnings

if __name__ == "__main__":
    args = sys.argv[1:]
    sequence = "--sequence" in args
    args = [a for a in args if a != "--sequence"]
    bad = 0
    board = TaskBoard()
    for path in args:
        msg, errors, warnings = check_file(path)
        if sequence and not errors:
            try: board.apply(msg)
            except ValueError as e: errors.append(str(e))
        print(path, "OK" if not errors else "KLAIDOS: " + "; ".join(errors),
              ("| ĮSPĖJIMAI: " + "; ".join(warnings)) if warnings else "")
        bad += bool(errors)
    sys.exit(1 if bad else 0)
