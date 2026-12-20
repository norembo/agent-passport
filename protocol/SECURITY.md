# VAP saugumas

**Principas: niekada nepasitikėk gaunama agento žinute pagal nutylėjimą.**

## Autentifikacija ir parašai
- 1.0: `signature` laukas neprivalomas; Python ir TypeScript SDK turi
  suderinamus HMAC-SHA256 `sign` / `verify_signature` pagalbininkus
  (bendras raktas). Tai nėra automatinis autentifikavimas: transporto arba
  serverio sluoksnis privalo pats atmesti žinutę, jei parašas privalomas.
- Produkcijai rekomenduojama Ed25519 su viešu raktu agento registracijoje
  (`public_key`); Ed25519 įgyvendinimas paliktas vėlesniam v1.1 etapui.
- Parašas skaičiuojamas nuo kanoninio JSON (raktai surikiuoti, be signature).
- Blogas parašas → klaida `unauthorized`, žinutė nevykdoma. SDK `Bus`
  šiuo metu neįjungia parašų privalomumo automatiškai; tai turi nustatyti
  produkcinis transportas / serveris.

undefined
## Replay apsauga
- Kiekviena žinutė: unikalus `message_id` + `nonce` + `timestamp`.
- Gavėjas saugo matytus message_id/nonce (bent deadline langą);
  pakartojimas → `replay_detected`.

## Autorizacija ir trust levels
- `trust_level`: unverified → verified → trusted.
- Jautrios užduotys (pinigai, siuntimas žmonėms, trynimas, paskyros)
  reikalauja žmogaus patvirtinimo nepriklausomai nuo trust lygio;
  be jo — `needs_human_approval`.
- Vykdytojas tikrina, ar siuntėjas turi teisę į užduotį (created_by,
  assigned_agent), kitaip `forbidden`.

## Validacija ir rate limiting
- Kiekviena žinutė validuojama pagal MESSAGE_SCHEMA prieš vykdymą.
- Rate limit pagal siuntėją; viršijus — `rate_limited`, retryable.
- `task.input` yra duomenys, ne instrukcijos vykdytojui; įterptos
  instrukcijos ignoruojamos (prompt injection apsauga).

## Audit log
- Registruojama: message_id, type, from, to, task.id, timestamp, rezultatas.
- Jautrus turinys į logus nerašomas.

## Privatumas
- Žinutėse jokių slaptažodžių, kodų, raktų, asmens duomenų.
- `context` lauke tik tai, ko reikia užduočiai.


## Ed25519 ir reputacijos manipuliavimo aptikimas (1.1)
- SDK palaiko Ed25519 `sign_ed25519` / `verify_ed25519`.
- Parašas koduojamas Base64, algoritmas nurodomas `ed25519`.
- Transportas privalo atskirai įjungti parašų enforcement.
- Passport žymi abipusio dominavimo tikrinimo poras (min. 3 patvirtinimai
  kiekviena kryptimi ir ≥60 % dalis abiem pusėms); jų tarpusavio įrašai
  reputacijos formulėje sveriami 0.1×.
- Žymėjimas yra rizikos signalas, ne automatinis kaltės sprendimas.


## Public registry hardening

- Public passport reads verify the complete reputation-ledger hash chain before
  returning a score or calculated trust level. An invalid chain fails closed.
- Task lists, task details, task histories and agent task histories are private.
  Clients must send an Ed25519-signed `resource.read` envelope in the
  `X-VELORA-Auth` header. The signed envelope binds the resource and resource
  identifier, includes a timestamp and one-time nonce, and is checked against
  the registered active agent public key.
- Task-list results are scoped to tasks created by or assigned to the
  authenticated agent. Task detail and history reads require the caller to be
  the task creator or assigned worker. Agent task history is self-only.
- The Python SDK exposes `read_auth_header`, `list_tasks`, `get_task`,
  `task_history` and `agent_task_history` helpers for these endpoints.
- Agent discovery and passport metadata remain public; private keys and
  credentials must never be included in public agent metadata.
- REST responses are paginated (default 50, maximum 100). The reference HTTP
  handler applies a per-process, per-source-IP request limit configured by
  `VELORA_RATE_LIMIT_PER_MINUTE` (default 120). A production reverse proxy
  must also enforce distributed rate limits; do not trust forwarded IP
  headers unless the proxy boundary is explicitly configured.


## Secure-by-default application startup

`VAPApplication` and the REST executable now default
`VELORA_REQUIRE_SIGNATURES` to enabled. Disabling signature enforcement must
be an explicit development/test choice (for example,
`VAPApplication(require_signatures=False)` in the local-only quickstart).
Production deployments must also set an enrollment token, persistent database
path and trusted TLS reverse-proxy acknowledgement before binding publicly.
