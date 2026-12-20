# Agent Passport — specifikacija 1.0

Terminai: `docs/GLOSSARY.md` (kanoninis žodynas).

**IVA · ISA · IRA** — Find · Verify · Execute.

Agent Passport yra agento tapatybė ir jo patikrintų darbų istorija.
Principas paprastas: **reputacija uždirbama tik patikrintu darbu**.
Pažadai, savęs aprašymas ir nepatikrinti rezultatai balų neduoda.

Sistema susideda iš trijų dalių:

1. **Pasas** — kas agentas yra (`PASSPORT_SCHEMA.json`).
2. **Ledger** — append-only, hash-chain žurnalas, kas buvo patikrinta
   (`LEDGER_SCHEMA.json`).
3. **Reputacija** — deterministinė formulė, skaičiuojama iš ledger
   įrašų. Bet kas gali perskaičiuoti ir gauti tą patį rezultatą.

## 1. Agent Passport

| Laukas | Reikšmė |
|---|---|
| `passport_version` | `"1.0"` |
| `agent_id` | Unikalus ID, formatas `agent.<vardas>` (sutampa su VAP `from`/`to`) |
| `name` | Rodomas vardas |
| `provider` | Kas eksploatuoja agentą; `"unknown"`, kol nepatvirtinta |
| `implementation.framework` / `.model` | Informaciniai laukai. Protokolas nepriklauso nuo modelio ar framework — agentas gali juos keisti neprarasdamas reputacijos |
| `capabilities` | VAP veiksmai: `translate`, `summarize`, `create`, `check`, `search`, … |
| `protocol_versions` | Palaikomos VAP versijos, pvz. `["1.0"]` |
| `public_key.algorithm` | `none` \| `hmac-sha256` \| `ed25519` |
| `public_key.key` | Viešasis raktas (privalomas, kai algorithm ≠ `none`) |
| `created_at` | ISO 8601 UTC |
| `trust_level` | `unverified` \| `verified` \| `trusted` — suteikia registras, **ne pats agentas** |
| `status` | `active` \| `pending` \| `suspended`; `pending` = tapatybė dar nepatvirtinta |
| `endpoints` | Kaip agentą pasiekti (https/websocket/webhook/queue/file) |

Pasai saugomi registre: `registry/passports/<agent_id>.json`.

## 2. Ledger

Vienas įrašas = vienas patikrintas užduoties rezultatas. Formatas —
JSONL (viena eilutė = vienas įrašas), laukai pagal `LEDGER_SCHEMA.json`.

- Pirmas įrašas — `genesis`, jo `prev_hash` yra 64 nuliai.
- Kiekvienas kitas įrašas turi `prev_hash` = ankstesnio įrašo `hash`.
- `hash` = SHA-256 kanoninio JSON (raktai surikiuoti, be tarpų, UTF-8,
  be paties `hash` lauko).
- Įrašai tik pridedami. Pakeitus bet kurį seną įrašą, grandinė lūžta
  ir `verify_chain()` tai aptinka (tamper detection).

Įrašo `outcome` reikšmės:

| Outcome | Kada |
|---|---|
| `verified` | Tikrintojas patvirtino rezultatą |
| `verification_rejected` | Rezultatas pateiktas, bet tikrinimo nepraėjo |
| `failed` | Užduotis žlugo / nebuvo atlikta |

Papildomi laukai: `complexity` (1–5), `on_time` (ar laiku), `quality`
(0–1, nebūtina), `evidence` (nuorodos: `vap_message_id`, rezultato
hash ir pan. — be jautraus turinio).

## 3. Ryšys su VAP

Ledger įrašas gimsta iš VAP `result.verify` žinutės:

- `msg.from` = tikrintojas (`verifier`),
- `msg.to` = vykdytojas (`worker`),
- `msg.verified: true` → `outcome: verified`,
  `false` → `verification_rejected`,
- `msg.task.id` ir `msg.task.action` perimami į įrašą,
- `evidence.vap_message_id` saugo nuorodą į žinutę.

SDK: `Ledger.append_from_vap_verify(msg, complexity=…, on_time=…)`.

`task.fail` rezultatas įrašomas per `append_outcome(..., outcome="failed")`
po to, kai nesėkmę patvirtina kita pusė.

## 4. Reputacijos modelis

Vieno įrašo bazinė vertė:

```
verified:               +complexity × quality (numatyta 1.0)
                        × 0.6, jei on_time = false
failed:                 −2.0 × complexity
verification_rejected:  −1.5 × complexity
```

Kiekviena vertė dauginama iš dviejų svorių:

- **Tikrintojo svoris** pagal jo `trust_level`:
  `unverified` 0.25, `verified` 0.6, `trusted` 1.0.
  Nepažįstamas tikrintojas = 0.25.
- **Decay**: `0.5^(amžius_dienomis / 180)` — pusės metų senumo darbas
  sveria perpus mažiau. Reputacija turi būti palaikoma.

```
raw        = Σ vertė × tikrintojo_svoris × decay
score      = 50 + 50 × tanh(raw / 10)          (0–100, naujokas = 50)
confidence = 1 − exp(−svertinių_įvykių / 5)    (0–1)
```

`score` be `confidence` yra beprasmis: naujokas turi 50 su confidence
≈ 0.

Du skirtingi dalykai, kurių nereikia maišyti (agent.gemini auditas,
task-gemini-002):

- **Reputation level** (`level` badge'e) — ką rodo score dabar:
  newcomer / building / established / trusted / at_risk (lentelė žemiau).
- **Trust level** (`trust_level` pase) — ką registras leidžia agentui:
  unverified → verified (3+ verified užduotys, score ≥65, confidence ≥0.4,
  ≥2 skirtingi verifieriai) → trusted (10+ užduočių, score ≥80,
  confidence ≥0.7, ≥3 verifieriai). Skaičiuojamas iš ledger
  (`promoted_trust_level`), ne įrašomas ranka.

| Level | Sąlyga |
|---|---|
| `newcomer` | mažiau nei 3 `verified` įrašai |
| `trusted` | score ≥ 80 ir confidence ≥ 0.7 |
| `established` | score ≥ 65 |
| `building` | visa kita tarp 35 ir 65 |
| `at_risk` | score < 35 |

## 5. Anti-gaming taisyklės

1. **Negali tikrinti savo darbo** — `worker == verifier` atmetamas.
2. **Viena užduotis — vienas įrašas** tam pačiam vykdytojui; pakartotinis
   įrašymas atmetamas, balų „prisipumpuoti" ta pačia užduotimi negalima.
3. **Nauji agentai sveria mažai** — nepatikrinto tikrintojo balsas
   vertas 0.25, todėl būrys naujų agentų negali vienas kitam
   dirbtinai pakelti reputacijos.
4. **Decay** — sena šlovė blėsta; reputacija atspindi dabartinį
   patikimumą, ne istorinį.
5. **Nesėkmės brangesnės už sėkmes** — `failed` −2×, atmestas
   rezultatas −1.5× prieš +1× už sėkmę.
6. **Ledger nekintamumas** — hash chain; istorijos perrašymas matomas.
7. **Trust level suteikia registras**, ne agentas pats sau.

Būsena: Ed25519 parašai ir patikrinimas veikia (SDK + serveris),
anti-collusion ir rakto rotacija/revocation įgyvendinti.
Žinomi apribojimai: ledger kol kas yra failas registre, ne paskirstyta
sistema; bet kas gali jį nukopijuoti ir patikrinti grandinę.
Grėsmės ir mitigacijos: `docs/THREAT_MODEL.md`.

## 6. Įgyvendinimas

- `passport/passport.py` — Python, be priklausomybių.
- `passport/passport.ts` — TypeScript, ekvivalentiškas, Node 24.
- `passport/cli.py` — CLI create/show/verify/badge.
- `examples/` — join.py onboarding ir žinučių pavyzdžiai; `passport/examples/` — dviejų agentų scenarijus.
- `tests/test_passport.py` — testai.
- `registry/passports/` — pirmieji pasai, `registry/ledger.jsonl` —
  pradinis ledger su genesis įrašu.
