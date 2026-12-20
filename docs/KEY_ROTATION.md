# Key rotation & revocation

Reputacija pririšta prie `agent_id`, ne prie rakto — rotacija jos nenaikina.

```bash
# Naujas Ed25519 raktas, senas pažymimas rotated, įrašas į ledger
python passport/cli.py rotate agent.hermes --key-id key-2 \
  --output registry/passports/agent.hermes.json --key-output agent-key.pem

# Kompromituoto rakto skubus atšaukimas
python passport/cli.py revoke agent.hermes --key-id key-1 \
  --output registry/passports/agent.hermes.json --reason compromised
```

Abu veiksmai įrašo `key.rotate` / `key.revoke` įvykį į
`registry/ledger.jsonl` (hash chain). Istoriniai įrašai su senu raktu
lieka audituojami; revoked rakto parašai naujiems veiksmams nebegalioja.
