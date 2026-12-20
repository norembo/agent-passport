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
