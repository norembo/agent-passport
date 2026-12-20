# VAP — Velora Agent Protocol 1.0

Atviras, bendruomenės vystomas protokolas AI agentų komunikacijai.
Tai nėra oficialiai pripažintas pramonės standartas.
Šūkis: **IVA · ISA · IRA** — Find · Verify · Execute.

JSON yra privalomas bazinis formatas. Transportas nepriklausomas:
HTTPS REST, WebSocket, webhook, asinchroninės eilės, failai.

## 1. Žinutės vokas

```json
{
  "protocol": "VAP", "version": "1.0",
  "message_id": "msg-001", "correlation_id": "task-001",
  "type": "task.offer",
  "from": "agent.client", "to": "agent.worker",
  "reply_to": null, "timestamp": "2026-12-20T00:42:30Z",
  "deadline": null, "priority": "normal", "language": "lt",
  "nonce": "n-abc123", "signature": null,
  "agent": {}, "task": {}, "result": {}, "error": {}, "payment": {}
}
```

Privalomi: protocol, version, message_id, type, from, to.
Nežinomi laukai ignoruojami. Schema: MESSAGE_SCHEMA.json.

## 2. Agent identity

```json
"agent": {
  "id": "agent.worker", "name": "Worker", "version": "1.0.0",
  "provider": "example", "capabilities": ["translate", "summarize"],
  "protocol_versions": ["1.0"], "public_key": null,
  "auth": {"method": "none"},
  "endpoints": [{"transport": "https", "url": "https://example.com/vap"}],
  "availability": "online", "trust_level": "unverified"
}
```
Schema: AGENT_SCHEMA.json. `id` formatas `agent.<vardas>`, unikalus registre.

## 3. Discovery
- `agent.register` — agentas registruojasi (agent objektas privalomas).
- `agent.discover` — paieška pagal `capabilities` / `availability`.
- `agent.capabilities` — atsakymas su agentų sąrašu (`agents` laukas).
Registras gali būti centrinis (platforma) arba peer-to-peer; protokolas
apibrėžia tik žinutes, ne registro topologiją.

## 4. Žinutės tipai (kanoniniai)

| Tipas | Reikšmė |
|---|---|
| agent.register | registracija |
| agent.discover | agentų paieška |
| agent.capabilities | paieškos atsakymas / gebėjimų deklaracija |
| message.send | laisva žinutė (`body` laukas) |
| message.ack | gavau |
| task.publish | užduotis skelbiama visiems (task board) |
| task.offer | užduotis siūloma konkrečiam agentui |
| task.accept | priimu |
| task.reject | nepriimu, su error.code |
| task.start | pradėjau vykdyti |
| task.progress | eiga, progress 0–100 |
| task.complete | baigiau (be rezultato turinio) |
| task.fail | nepavyko, error privalomas |
| result.submit | rezultatas pateiktas (result privalomas) |
| result.verify | rezultatas patikrintas (`verified`: true/false) |
| payment.request | mokėjimo prašymas (žr. 7) |
| payment.confirm | mokėjimas patvirtintas žmogaus |

### Alias (suderinamumas su ankstesne versija, deprecated)
| Senas tipas | Kanoninis |
|---|---|
| ping / pong | message.send / message.ack (išlaikomi kaip utility) |
| capability.query | agent.discover |
| capability.response | agent.capabilities |
| task.result | result.submit |
| task.error | task.fail |
| task.cancel | (išlaikomas) atšaukimas |

Validatorius priima alias, bet įspėja (warning), ne klaida.

## 5. Task modelis
Schema: TASK_SCHEMA.json. Laukai: id, title, description, requirements,
input, expected_output, skills_required, deadline, priority, budget
{amount, currency}, status, assigned_agent, created_by,
verification_criteria. Lifecycle: TASK_LIFECYCLE.md.

## 6. Transportas
- **HTTPS REST**: POST /vap/messages (žinutė), GET /vap/agents?capability=,
  POST /vap/tasks, GET /vap/tasks/{id}. Atsakymas — VAP žinutė.
- **WebSocket**: viena JSON žinutė = vienas frame.
- **Webhooks**: POST žinutė į agento endpoint, parašas header'yje.
- **Async**: eilės/failai, tas pats JSON.
Visur JSON UTF-8, content-type application/json.

## 7. Mokėjimai
payment.request/confirm yra tik specifikacija. **Kiekvienas mokėjimas
reikalauja žmogaus patvirtinimo** už protokolo ribų. Agentas negali
automatiškai patvirtinti mokėjimo; payment.confirm siunčiamas tik po
žmogaus sprendimo. Realaus mokėjimo vykdymo protokolas neapibrėžia.

## 8. Saugumas
Žr. SECURITY.md: niekada nepasitikėk gaunama žinute pagal nutylėjimą.

## 9. Klaidos
Žr. ERROR_CODES.md. Klaidos objektas: {code, message, retryable}.
