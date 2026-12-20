# Operations: disputes, SLA, freeze, offline, compliance, lineage

All implemented in `passport/passport.py` (44 tests green):

- **Dispute/appeal** — `open_dispute()` + `resolve_dispute()`: 2–3
  independent trusted reviewers, majority decides, original verifier
  and worker excluded.
- **SLA metrics** — `sla_metrics()`: on_time rate, error rate, avg
  response seconds. **Cost profile**: avg cost + avg tokens from
  ledger evidence — "fast and cheap" vs "expensive but trusted".
- **Emergency freeze** — `freeze_agent()` / `is_frozen()`; the server
  gatekeeper rejects claims from frozen agents immediately.
- **Offline snapshot** — `offline_snapshot()` / `verify_snapshot()`:
  compact signed JSON (QR-ready) with trust level + ledger root for
  air-gapped verification.
- **Compliance export** — `compliance_export()`: who did what, when,
  verified by whom (EU AI Act audit trail), JSON → PDF downstream.
- **Lineage** — `lineage_inheritance()`: v2 inherits half the distance
  from neutral score and half the confidence, cryptographically
  linked to its predecessor.
