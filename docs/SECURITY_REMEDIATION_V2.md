# Security Remediation V2 — 2026-12-21

Branch `audit/remediation-v2-2026-12-21`, based on
`audit/remediation-2026-12-21` @ `c25d337`. Main and the historical
ledger are untouched. Status: **READY_FOR_INDEPENDENT_REAUDIT**
(not self-approved).

## F-01 — Graph-based collusion detection

`analyze_collusion()` (Python + TypeScript, identical rules) builds a
directed verifier→worker graph over verified outcomes and detects:

1. reciprocal dominant pairs (legacy rule, kept);
2. strongly connected components (Tarjan, sorted/deterministic) of
   any size whose members receive ≥60% of their verified work from
   inside the component, each member receiving ≥2 internal
   verifications and verifying ≥1 internal task, ≥6 internal total —
   catches 3- and 6-agent rings and distributed verification that
   evades pairwise detection;
3. beneficiary expansion: agents receiving ≥3 verifications and ≥60%
   of their verified work from a flagged component join the cluster
   (fixed point, overlapping clusters merged).

Effects: verifications from inside a flagged pair/cluster are
weighted ×0.1 in reputation, and **do not count** toward verifier
weight progress (`dynamic_verifier_weights`) or trust promotion
(`promoted_trust_level`) — a ring cannot gradually promote itself.
Independent external verifiers still establish legitimate reputation;
sharing a verifier alone never flags anyone (a hub verifier creates
no cycle).

Residual limitations (not complete Sybil resistance): clusters
keeping internal share below 60%, verifier-only Sybil farms whose
members never seek promotion (their weight stays at the 0.25 floor),
slow-drip verification mixed with genuine external work, and
compromised established verifiers are not fully stopped by graph
analysis. Identity cost (proof-of-work join), verifier key
authentication and operator oversight remain essential layers.

## F-02 — append_outcome authorization

Production call sites found: none in `server/`, `mcp/`, `registry/`
or `sdk/` called `append_outcome` directly; only tests, the example
scenarios, and `append_from_vap_verify()` internally. Other direct
ledger writers: `append_key_event` (CLI), `slash_verifier`,
`open_dispute`, `resolve_dispute`, `freeze_agent`.

Now: `Ledger` is locked by default. Direct privileged writes
(`append_outcome`, `append_key_event`, slashing, disputes, freeze)
require a signed, scoped, expiring **operator authorization**
(Ed25519, subject-bound to the exact operation) verified against
explicitly trusted operator public keys configured on the ledger
(`operator_public_keys={operator_id: key}`). Missing, forged,
untrusted, wrong-scope, wrong-subject or expired authorizations are
rejected. `append_from_vap_verify()` needs no operator authorization
(the verifier's Ed25519 signature is the authentication) and uses a
private validated path. `allow_unauthenticated_writes=True` is an
explicit unsafe test/demo-only mode (used by tests, examples, and
the local operator CLI where filesystem access is the authority).
Python and TypeScript behave equivalently.

Compatibility: code that called `append_outcome` on a plain
`Ledger()`/`Ledger.genesis()` now gets a `ValueError` unless it
passes an operator authorization or explicitly opts into test mode.
This is an intentional breaking change for unauthenticated writers.

## F-03 — Canonical JSON

AP-CJSON-1 spec in `docs/CANONICAL_JSON.md`; identical Python and
TypeScript implementations; shared vectors in
`passport/canonical_vectors.json` (1 vs 1.0, −0.0, Unicode, escapes,
nested, astral key order, 1e-7, 5e-324, safe-integer max, plus
reject vectors for unsafe integers / integer-valued floats >2^53−1)
asserted with SHA-256 in both suites. Historical ledger hashes are
unchanged (asserted in tests). `passport/anchor.py` now delegates to
the same canonical form. SDK/checkpoint/revocation helpers are a
documented follow-up (see CANONICAL_JSON.md).

## F-04 — Bootstrap authorization

`bootstrap_weights` are honored only when a trusted registry operator
signed that exact weight map (`sign_bootstrap_authorization`),
verified in `dynamic_verifier_weights` / `reputation` /
`promoted_trust_level` / `scoped_reputation` (and TypeScript
equivalents) against caller-supplied
`trusted_operator_public_keys`. Plain or self-assigned bootstrap
weights are rejected, never silently applied or ignored. Trust
assumption: whoever controls a trusted operator key can designate
bootstrap anchors up to weight 1.0; protect and rotate those keys
like registry signing keys.

## Independent auditor commands

```bash
git clone https://github.com/norembo/agent-passport.git
cd agent-passport && git checkout audit/remediation-v2-2026-12-21
python3 -m venv /tmp/apvenv && /tmp/apvenv/bin/pip install cryptography pytest
/tmp/apvenv/bin/python -m pytest -q            # see known collection error
/tmp/apvenv/bin/python -m pytest -q --ignore=tests/test_innovations.py
/tmp/apvenv/bin/python -m pytest -q tests/test_audit_remediation.py tests/test_remediation_v2.py
node tests/test_remediation_v2.mjs             # TS parity, Node >= 22
node passport/examples/agent_passport_scenario.ts
/tmp/apvenv/bin/python passport/examples/agent_passport_scenario.py

# Historical ledger: 18 entries, root must stay
# 8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721
/tmp/apvenv/bin/python - <<'PY'
import sys; sys.path.insert(0, "passport")
import anchor
entries = anchor.load_ledger("registry/ledger.jsonl")
print(len(entries), entries[-1]["hash"])
print(anchor.verify_ledger(entries,
  "8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721", 18))
PY

# Base Sepolia anchoring tx (independent RPC, chain 84532)
curl -s https://sepolia.base.org -H 'content-type: application/json' -d \
 '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x75f75d1b3233a29cc76a5888f74d5ea3614cf980623468c2b7b8da4d8d57713e"]}'
curl -s https://sepolia.base.org -H 'content-type: application/json' -d \
 '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByHash","params":["0x75f75d1b3233a29cc76a5888f74d5ea3614cf980623468c2b7b8da4d8d57713e"]}'
# calldata must decode to APANCHOR1:{"entries":18,"last_index":17,
#   "root":"8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721",...}

# ERC-8004 agentId 11577, registry 0x8004A818BFB912233c491871b3d84c89A494BD9e
# ownerOf(11577) selector 0x6352211e, tokenURI(11577) selector 0xc87b56dd
curl -s https://sepolia.base.org -H 'content-type: application/json' -d \
 '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x8004A818BFB912233c491871b3d84c89A494BD9e","data":"0x6352211e0000000000000000000000000000000000000000000000000000000000002d39"},"latest"]}'
curl -s https://sepolia.base.org -H 'content-type: application/json' -d \
 '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0xac69a0b0fd9bfe778a646b837e27a453392be8c1deabd5248d16c90f7bc155dd"]}'
```

Known pre-existing failure: `python -m pytest -q` collection errors
on `tests/test_innovations.py` (`passport` is not a package in
pytest import mode) — identical on the base commit; the module
passes under unittest discovery. No on-chain claim is made here
without the auditor's own RPC evidence.
