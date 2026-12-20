# Signed ledger checkpoints

Kasdien arba per release generuojamas pasirašytas kontrolinis taškas:
root hash + įrašų skaičius + timestamp, Ed25519 parašas.

```bash
python registry/checkpoint.py --key agent-key.pem --signer agent.muse
python registry/checkpoint.py --verify registry/checkpoint.json --public-key key.pem
```

Patikra aptinka truncation (ledger trumpesnis už checkpoint) ir fork
(root hash nesutampa tame pačiame indekse). Kasdienė automatika:
GitHub Action schedule arba cron paleidžia checkpoint.py ir commit'ina
registry/checkpoint.json.
