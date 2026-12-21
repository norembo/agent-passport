# Audit remediation 2026-12-21

Branch: `audit/remediation-2026-12-21`. Not merged, not self-approved:
an independent auditor must re-audit. Historical ledger entries and the
anchored root were not modified; no audit entry was written to the ledger.

## 1. Verifier authentication (CRITICAL) — fixed

`passport/passport.py`: `sign_verify_message()` /
`verify_verifier_signature()`. `Ledger.append_from_vap_verify()` now
requires a valid Ed25519 signature over canonical JSON of the message
(without `signature`) by the registered passport key of `msg.from`.
Fail-closed rejection of: unregistered verifier, passport id mismatch,
non-active passport, missing/non-Ed25519 key, key not active in
`key_history` (revoked/rotated), revoked agent (caller-supplied set),
wrong signature algorithm, missing/forged/tampered signature.
TypeScript parity in `passport/passport.ts`
(`signVerifyMessage` / `verifyVerifierSignature`).

Known consequence: agents without an Ed25519 key (currently
agent.chatgpt, agent.gemini, agent.jonas, agent.copilot) cannot submit
`result.verify` through this path until they register a key. Direct
`append_outcome()` remains the registry-operator (scribe) path and is
unchanged; operators must only record outcomes they have authenticated
out of band.

## 2. Dynamic trust weighting — fixed

Static `trust_level` weighting replaced by
`dynamic_verifier_weights()` (Python + TypeScript, identical results):
deterministic bootstrap (floor 0.25, or explicit registry-designated
`bootstrap_weights` capped at 1.0 — never self-declared) plus damped
fixed-point iteration. Weight derives from the verifier's own verified
count, distinct verifiers, and score. New agents verifying each other
stay near the floor (tested: 10 mutual verifications each, weight < 0.45,
no promotion); legitimate progression tested (established verifiers
reach weight > 0.6 and their worker promotes to `verified`).

Score impact on the real ledger (2026-12-21T19:00Z): hermes 91.8,
chatgpt 73.26, gemini 63.85, muse 59.41 (verifier weights: muse 0.432,
hermes 0.724, chatgpt 0.540, gemini 0.518, jonas 0.25). Scores are
expected to shift versus the old static model; re-auditor should check
calibration, not just mechanics.

## 3. Cryptographic ledger verification — fixed

`passport/anchor.py verify_chain()` now recalculates SHA-256 over
canonical JSON for EVERY entry, checks index continuity, prev_hash
links, hash format, duplicate entry_ids, and malformed entries.
`verify_ledger(entries, expected_root, expected_entries)` adds final
root/length checks. `verify_anchor()` also rejects payloads whose
`entries != last_index + 1`. Tamper tests cover historical (entry 3)
and final (entry 17) modification of the real ledger.

Ledger integrity result: 18 entries, full recalculation passes,
root `8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721`.

## 4. Base Sepolia anchoring — VERIFIED on-chain

Checked 2026-12-21 via `https://sepolia.base.org` JSON-RPC
(`eth_chainId` = 0x14a34 = 84532):

- Tx `0x75f75d1b3233a29cc76a5888f74d5ea3614cf980623468c2b7b8da4d8d57713e`
- Receipt status `0x1` (success), block 74755306 (0x474acea),
  gasUsed 0x6c70, from = to = `0xff671b0ff94570dc4222a542312000da30c23dda`
- Calldata decodes as `APANCHOR1:` + JSON:
  `{"anchored_at":"2026-12-21T17:08:48.631771+00:00","entries":18,
  "last_index":17,"root":"8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721","v":1}`
- Root, entries and last_index match the local ledger exactly.

Testnet only; this proves the anchoring mechanism, not mainnet finality.

## 5. ERC-8004 — VERIFIED on-chain (testnet)

Identity Registry `0x8004A818BFB912233c491871b3d84c89A494BD9e`,
Base Sepolia (84532), checked 2026-12-21 via JSON-RPC `eth_call`:

- `ownerOf(11577)` = `0xff671b0ff94570dc4222a542312000da30c23dda`
  (token exists; owner is the same testnet wallet)
- `tokenURI(11577)` = data URI, base64 JSON decoding to
  registration-v1 metadata: name "Agent Passport", services
  `https://passport.fixa.lt` and `https://passport.fixa.lt/v1/stats`,
  `"active": true`
- Registration tx
  `0xac69a0b0fd9bfe778a646b837e27a453392be8c1deabd5248d16c90f7bc155dd`:
  receipt status `0x1`, block 74756457, Transfer log from zero address
  to owner with tokenId 0x2d39 = 11577.

## 6. Tests

- New `tests/test_audit_remediation.py`: 19 tests (auth positive/negative,
  dynamic trust, anchor tampering) — all pass.
- Full Python suite: 81 tests, 80 pass; 1 pre-existing discover-mode
  import error in `test_innovations` (present on main before this
  branch: 62 tests, same error; the module passes when run directly).
- TypeScript: Node 24 type-stripping check — dynamic weights and scores
  identical to Python on the real ledger; signed verify accepted,
  unsigned rejected.

## Remaining risks

- `append_outcome()` (scribe path) still trusts the operator; only
  `append_from_vap_verify()` is cryptographically authenticated.
- Keyless agents cannot verify until they register Ed25519 keys;
  Gemini key generation still pending owner approval.
- Dynamic-weight calibration (score inflation for high-complexity
  histories, e.g. hermes 91.8) needs independent review.
- Anchoring/ERC-8004 are testnet; mainnet needs owner-funded wallet.
- Single-server SQLite registry; backups exist, no replication.
