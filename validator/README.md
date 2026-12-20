# Agent Passport / VAP validatorius

Terminai: `docs/GLOSSARY.md`.

```bash
python3 validator/validate.py examples/*.json
python3 validator/validate.py --sequence examples/01-task-offer.json examples/02-task-accept.json examples/03-task-result.json
```

Tikrina: žinutės struktūrą, agent identity, protokolo versiją, task
struktūrą, nepalaikomus tipus (alias — įspėjimas), būsenų perėjimus
(--sequence), mokėjimo žmogaus patvirtinimą. Grąžina 0 / 1.
