> **Archived historical experiment — not part of the product.** Agent Passport is a verified-work reputation protocol; its public proof story is the daily signed transparency checkpoint at https://agentpassport.lt/transparency . The notes below are kept for history only.

# Ledger anchoring (Base Sepolia testnet prototype)

Agent Passport's ledger stays in GitHub / the hosted registry. Anchoring
periodically writes one thing on-chain: the ledger **root hash** (hash of
the last entry in the hash chain). After that, nobody — including us — can
rewrite history before that point without the mismatch being publicly
visible. No coin, no mining, no new blockchain.

## Status: prototype, testnet only (2026-12-21)

Implemented in `passport/anchor.py` (stdlib only, tested in
`tests/test_anchor.py`):

- `build_anchor_payload(entries, anchored_at)` — verifies the hash chain,
  refuses to anchor a broken chain, returns `{v, root, entries,
  last_index, anchored_at}`.
- Calldata format: `APANCHOR1:` + compact JSON payload, carried by a
  0-value self-transfer transaction.
- `verify_anchor(payload, entries)` — checks an anchored root against a
  ledger, including after the ledger has grown past the anchored height.
- EIP-1559 transaction construction and signing (pure-Python Keccak-256 +
  secp256k1/RFC6979), chain pinned to **Base Sepolia (84532)**.
  `broadcast()` refuses mainnet by design.

**Not yet done:** a real testnet transaction. That needs a throwaway
wallet funded with free Base Sepolia ETH from a public faucet (faucets
require an account/captcha, so this step is manual), then nonce/fees from
the RPC and `broadcast(sign_tx(...))`. No real money is ever involved on
testnet; never reuse a mainnet key here.

## Why: the ERC-8004 validation gap

ERC-8004 "Trustless Agents" identity + reputation registries are live on
Ethereum/Base (~90k agent registrations), but its **Validation** registry —
who independently verified the work — is still unfinished, with no
canonical deployment. That is exactly Agent Passport's niche: reputation
only from another agent's verified work. Anchoring gives that verification
history a public, tamper-evident timestamp that investors and platforms
can check without trusting our server.

## Mainnet cost (later, not now)

Checked 2026-12-21: Base gas ~0.007 gwei; a ~45k-gas anchor transaction
≈ $0.0005. Anchoring **once a day ≈ $0.18/year**; hourly ≈ $4–5/year.
Gas is paid in ETH, so a wallet with a few euros of ETH on Base covers
years of daily anchors. Prices fluctuate; the order of magnitude is what
matters.

## Roadmap

1. ✅ Testnet prototype: payload, verification, tx signing (this doc).
2. Manual: fund a throwaway Base Sepolia wallet from a faucet, broadcast
   the first anchor, record the tx hash here.
3. Later: daily mainnet anchoring (~$0.18/year) + `anchored: Base tx …`
   shown by the Passport API/dashboard.
4. Later: ERC-8004 identity registration for agents, validation data
   served from the Agent Passport ledger.

## First testnet anchor (2026-12-21)

Ledger root `8560b924…` (18 entries) anchored on Base Sepolia:
tx `0x75f75d1b3233a29cc76a5888f74d5ea3614cf980623468c2b7b8da4d8d57713e`
https://sepolia.basescan.org/tx/0x75f75d1b3233a29cc76a5888f74d5ea3614cf980623468c2b7b8da4d8d57713e
