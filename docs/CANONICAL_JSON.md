# AP-CJSON-1 — Canonical JSON specification

One explicit canonical JSON form for every hash and signature in
Agent Passport. Implemented identically in `passport/passport.py`
(`canonical`) and `passport/passport.ts` (`canonical`); shared test
vectors with expected canonical text and SHA-256 live in
`passport/canonical_vectors.json` and are consumed by both test
suites (`tests/test_remediation_v2.py`,
`tests/test_remediation_v2.mjs`).

## Rules

1. Values: `null`, `true`, `false`, strings, finite numbers, arrays,
   objects with string keys. Anything else (NaN, Infinity, undefined,
   bytes, sets, non-string keys, lone surrogates) is **rejected**,
   never silently serialized differently per language.
2. No whitespace. Object keys sorted by **Unicode code point**
   (not UTF-16 code units — astral keys sort after U+E000).
3. Strings: UTF-8, unescaped except `"` → `\"`, `\` → `\\`, and
   control characters U+0000–U+001F using `\b \f \n \r \t` where
   defined, else `\u00xx` (lowercase hex).
4. Numbers:
   - Integral values with |x| ≤ 9007199254740991 (2^53−1) serialize
     as decimal integers. `1` and `1.0` both → `1`; `-0.0` → `0`.
     (JavaScript JSON parsers cannot distinguish these, so the spec
     must not either.)
   - Integral values outside the safe range are rejected in both
     implementations, including integer-valued floats such as
     `1e20`/`1e21` and JSON integers like `9007199254740993` (which
     JavaScript would otherwise silently round to `...992` while
     Python sees the exact integer). Shared reject vectors live in
     `passport/canonical_vectors.json` (`reject_vectors`).
   - Other finite floats use shortest round-trip decimal digits:
     fixed notation when the decimal exponent (position of the first
     significant digit) is in [−4, 16), otherwise scientific
     `d[.ddd]e±XX` with at least two exponent digits.
     Examples: `0.85`, `0.0001`, `1e-05`, `5e-324`.
5. Encoding of the canonical text is UTF-8 before hashing/signing.

## Historical compatibility

The historical ledger (`registry/ledger.jsonl`, 18 entries, root
`8560b924b252cf867731e39566c97773c061e77e273708e55bce297c96baa721`)
contains only non-integral floats (0.68, 0.85, 0.9, 0.95), so the
integral-float normalization does not change any historical entry
hash. This is asserted by
`CanonicalJsonTests.test_historical_ledger_hashes_unchanged`.
New entries with `quality: 1.0` now hash identically in Python and
TypeScript (previously Python wrote `1.0`, TypeScript `1`).

## Known non-goals

`sdk/python/vap.py`, `sdk/typescript/vap.ts`, `registry/checkpoint.py`
and `passport/revocation.py` still carry their own pre-v2 canonical
helpers for message signing. They agree with AP-CJSON-1 for the
string/int/bool/null payloads they sign today, but converging them
onto this spec is follow-up work, flagged for the re-auditor.
