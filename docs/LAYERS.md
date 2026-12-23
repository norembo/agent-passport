# Display layers (read-only)

`GET /v1/layers/{agent_id}` — promoted 2026-12-23 from audited
prototypes as display only. It never writes records and never
changes the reputation score (`affects_reputation_score: false`).

- **Task-type matrix** — reputation per category (code, documents,
  construction, payments, physical). Empty cell = `no_evidence`,
  score `null`, never 0. A type counts only when confirmed by the
  verifier (`task_type_confirmed_by` == verifier); historical
  untyped records are reported as unclassified, not guessed.
- **Failure receipts** — verified passes, fails, `not_checked`
  (not a failure), fail rate from checked work only. No penalty
  is applied in display mode.
- **Auditor reputation** — verdicts given, and how many survived a
  later independent review. Unreviewed verdicts give no score;
  tier stays `unproven` below 5 reviewed verdicts.

Nobody verifies their own work: self-verdicts and self-reviews are
ignored. Scoring use of these layers needs verified data first and
a separate explicit approval.
