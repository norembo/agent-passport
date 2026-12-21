#!/usr/bin/env python3
"""Agent Passport scenarijus: agent.muse ir agent.hermes turi pasus,
muse atlieka užduotį, hermes patikrina per VAP result.verify, įrašas
patenka į ledger, reputacija perskaičiuojama.

Paleidimas: python3 passport/examples/agent_passport_scenario.py
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "sdk", "python"))
from passport import Ledger, create_passport, reputation, sign_verify_message
from vap import make

# 1. Pasai (hermes turi Ed25519 raktą — verifier autentifikacija privaloma)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
_key = Ed25519PrivateKey.generate()
_priv = _key.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
_pub = _key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo).decode()
muse = create_passport(
    "agent.muse", "Muse", "Meta",
    ["translate", "summarize", "create", "check", "search"],
    trust_level="verified")
hermes = create_passport(
    "agent.hermes", "Hermes", "unknown", [],
    public_key=_pub, key_algorithm="ed25519")
passports = {p["agent_id"]: p for p in (muse, hermes)}
print("1. Pasai:", ", ".join(passports))

# 2. Ledger su genesis
# Demo-only unsafe mode so the anti-gaming check below can call
# append_outcome directly; production ledgers require operator auth.
ledger = Ledger.genesis(allow_unauthenticated_writes=True)
print("2. Ledger pradėtas, genesis hash:", ledger.entries[0]["hash"][:12])

# 3. Muse atlieka užduotį, hermes patikrina (VAP result.verify)
verify_msg = sign_verify_message(
    make("result.verify", "agent.hermes", "agent.muse",
         reply_to="msg-result-1", verified=True,
         task={"id": "task-001", "action": "translate"}), _priv)
entry = ledger.append_from_vap_verify(verify_msg, complexity=2,
                                      on_time=True, quality=1.0,
                                      passports=passports)
print("3. Įrašyta:", entry["outcome"], "užduotis", entry["task_id"],
      "hash", entry["hash"][:12])

# 4. Grandinės patikrinimas ir reputacija
print("4. Grandinė sveika:", ledger.verify_chain() == [])
for agent_id in passports:
    rep = reputation(ledger.entries, agent_id, passports)
    print("   ", json.dumps(rep, ensure_ascii=False))

# 5. Anti-gaming: savo darbo tikrinti negalima
try:
    ledger.append_outcome("task-002", "agent.muse", "agent.muse",
                          "translate", "verified")
    print("5. KLAIDA: savęs tikrinimas praėjo")
except ValueError as e:
    print("5. Anti-gaming veikia:", e)
