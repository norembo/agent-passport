# VAP užduoties gyvavimo ciklas

```
task.publish ─► published ─► task.offer ─► offered
offered ─► task.accept ─► accepted ─► task.start ─► in_progress
in_progress ─► task.progress* ─► result.submit ─► submitted
submitted ─► result.verify ─► verified | verification_failed
offered ─► task.reject ─► rejected
accepted/in_progress ─► task.fail ─► failed
bet kuri būsena iki submitted ─► task.cancel ─► cancelled
in_progress ─► task.complete ─► completed (be result turinio)
```

## Būsenos
published, offered, accepted, in_progress, submitted, verified,
completed, failed, rejected, cancelled.

## Taisyklės
1. task.offer/publish gauna accept arba reject (publish — iš bet kurio).
2. Po accept privalomas galutinis result.submit, task.complete arba task.fail.
3. progress 0–100, nedidėjantis atgal.
4. result.verify siunčia užsakovas; verified=false → verification_failed
   arba naujas offer su pataisymais.
5. Tas pats message_id = ta pati žinutė (idempotentiškumas).
6. Deadline praėjęs: prieš accept → reject, po accept → fail,
   kodas deadline_exceeded.
7. Atsakymai turi reply_to ir tą patį task.id / correlation_id.
8. Neteisėti perėjimai (pvz. result.submit prieš accept) — klaida
   invalid_input; validatorius juos aptinka sekos režime.
