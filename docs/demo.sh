#!/usr/bin/env bash
# 60-second Agent Passport demo: passport -> task -> verify -> badge
set -e
cd "$(dirname "$0")/.."
echo "== 1. Create passport =="
python passport/cli.py create agent.demo --name "Demo Agent" \
  --provider demo --capability summarize \
  --output /tmp/demo-passport.json --key-output /tmp/demo-key.pem
echo "== 2. Verify passport =="
python passport/cli.py verify /tmp/demo-passport.json
echo "== 3. Submit + verify a task (another agent verifies) =="
python examples/join.py | grep -E 'smoke_test|result|status'
echo "== 4. Reputation badge from the ledger =="
python passport/cli.py badge agent.hermes
echo "== 5. Ledger integrity =="
python registry/checkpoint.py --output /tmp/demo-checkpoint.json
