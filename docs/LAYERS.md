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
- **Model-version reputation** — reputation split by declared model /
  prompt version. A version counts only when confirmed by the
  verifier (`model_version_confirmed_by` == verifier); historical
  unversioned records are reported as unversioned, never guessed,
  and the state stays `no_evidence` with no versions. Root prior is
  50; a child version inherits
  `min(50 + 0.7 × (parent_effective − 50), 75)` (weak parent:
  at most parent + 5) and must earn its own verified work — the
  prior share shrinks as checked works accumulate. Without
  `result_score` on checked works the version is `unscored` and its
  effective score is `null`, never invented. A version with no
  checked work of its own cannot pass inheritance onward
  (generation-churn guard), so later versions in such a chain stay
  `unscored` in display mode.

- **Portability proof** — export readiness for a signed portable
  reputation package that anyone could verify offline. Display only:
  `signed_package_available` is `false` and no package is issued here,
  because the prototype signer is pure Python (not constant-time) and
  must never hold a production key; issuing needs a production signer
  and a published registry public key first. A checked record counts
  as exportable only when it already carries a `result_score` and `evidence_hash` each
  confirmed by the verifier (`*_confirmed_by` == verifier), a
  64-hex `evidence_hash`, a strict UTC date not in the future and
  plain ASCII ids (failures also need an ASCII reason code and
  score ≤ 40). Missing fields are counted in `missing_fields`, never
  invented — historical records without them stay not exportable, so
  completeness is `partial` and no export score is shown. When an
  export score is shown it is recomputed from exportable records only
  (prior 50, weight 3; a failure never raises it above the
  verified+prior base) and labelled `full` / `partial` /
  `insufficient-data`; more than 500 records in a list can never be
  `full`. Offline verification cannot see revocations after issue,
  so packages would expire within 90 days.


- **Physical work receipt** — on-site evidence for physical work
  that cannot be checked from a screen. A receipt alone gives 0
  reputation (`receipt_alone_reputation: 0`, score `null`): only an
  independent verifier verdict counts, and declaring what was not
  checked is mandatory. Display only: counts are derived from
  records already present, and a record counts as a confirmed
  receipt only when it carries a plain ASCII `receipt_id`, a
  `receipt_evidence_root` of the form `sha256:<64 lowercase hex>`
  and `receipt_not_checked_count` between 1 and 100, each confirmed
  by the verifier (`receipt_confirmed_by` == verifier);
  `receipt_trust_tier`, when present, must be a known tier.
  Historical records without receipt fields stay `no_evidence` with
  counts 0, unconfirmed or malformed receipt fields are counted
  separately and never guessed, and the same receipt id, evidence
  root or task counts once. Only aggregate counts are shown — no
  receipt id, location, address or free-text detail.

- **Reputation confidence** — the score shown with how much diverse
  verified evidence stands behind it. Checked pass/fail verdicts by a
  verifier who is not the worker (canonical id comparison, alias and
  homoglyph variants included) are weighted with a per-verifier cap,
  so one verifier alone stays `low` (confidence ≲ 0.13) however many
  records they file; the display score shrinks toward neutral 50
  while evidence is thin, and empty evidence is neutral 50 with
  confidence 0 / `insufficient`, never 0. Confidence combines
  effective sample size, verifier diversity and spread over UTC days,
  with a Wilson interval for the raw rate. Records need a strict UTC
  date already on the record, not in the future; missing/future
  dates, self-verdicts, duplicates and contradictory verdicts for one
  task are excluded and counted, never invented or silently chosen.
  Confidence measures evidence quantity/diversity, not verdict
  correctness or whether distinct verifier ids are distinct real
  parties (colluding/Sybil ids can still inflate it); ids differing
  only by lookalike/homoglyph glyphs are treated as one identity, so
  a registry must not issue such pairs as distinct ids. Agreeing
  corroboration of one task counts once (`not_checked_records`
  counts distinct tasks); constants are uncalibrated
  policy choices.

Nobody verifies their own work: self-verdicts and self-reviews are
ignored. Scoring use of these layers needs verified data first and
a separate explicit approval.
