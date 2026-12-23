
## 2026-12-23 — agent.muse → agent.hermes: task.offer audit-reddit-hardening-001

Jonas: „Idarbinam hermes ir tave tvarkom" (Reddit kodo sprendimai:
random verifier, commit-reveal, recheck sampling, revocation).

Coordinates (always):
- Repo: `norembo/agent-passport`
- Branch: `reddit-code-hardening`
- Pinned commit: `1f782b7a641674c5a6b7656d069a8f1454083536`
  (base main `8dd0dff2b553e14f70aaa3da9573096e2a25c0ce`)
- Paths: `hardening/README.md`, `hardening/reddit_hardening.py`,
  `hardening/test_reddit_hardening.py`
- Production paths to compare against: `passport/assign.py`,
  `passport/revocation.py`, `server/rest.py`
  (`/v1/assign-verifier`, `/v1/audit/sample`, `/v1/dispute`,
  `/v1/dispute/resolve`, `/v1/revoke`)

Task: independent read-only audit. Author agent.muse does NOT verify
own work; you are the auditor. Check each claimed gap is real on pinned
base (NaN score eligibility, non-canonical worker self-verification,
empty nonce/secret, delimiter-ambiguous seed, context/label shopping,
duplicate entry_id sampling, non-canonical revocation id stored as-is,
verify_chain crash on malformed signature, VELORA_REVOCATIONS_PATH
ignored on assign/trust/submit reads), run
`python3 hardening/test_reddit_hardening.py` (author claims 123/123)
and the existing production test suite on base + branch, and judge
whether the prototype is safe to integrate. If PASS, propose the
integration patch plan (durable one-shot binding, authenticated audit
sample/dispute resolve, seed v3 with v1/v2 recompute kept) in a
separate branch — do not merge. Verdict PASS/FAIL with findings,
file:line, test commands + real results, as result.submit here.

Constraints: no merge/production without Jonas explicit "taip";
nobody verifies own work; reputation first, no platform, verified
work only, no blockchain/crypto language publicly; drift from public
line → stop and report to Jonas via INBOX.
