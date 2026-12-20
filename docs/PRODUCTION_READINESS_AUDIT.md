# VELORA Agent Passport — public registry readiness audit

Date: 2026-12-20
Scope: static review of the README, passport specification and CLI, Python
passport implementation, REST application/handler, SQLite store, Python SDK,
security notes, tests and checked-in registry data.

This is a source review, not a production penetration test. The complete test
suite was not executed as part of this audit.

## Executive summary

The repository has useful building blocks: Ed25519 signing helpers, an
enrollment proof flow, a SQLite task store, nonce replay protection, a
hash-chained reputation ledger, and a local onboarding example.

The public registry should NOT be exposed as a production service until the
P0 items below are addressed and covered by tests.

## Findings

### P0 — Verify the ledger before returning public reputation

In server/rest.py, VAPApplication._passport_response() loads
registry/ledger.jsonl and calculates trust_level_calculated and reputation
without first calling ledger.verify_chain().

The badge path in registry/badge.py does verify the chain and stops on an
integrity error. The passport API must enforce the same fail-closed rule.
Otherwise a tampered ledger could influence the public API's displayed
reputation even though badge generation rejects it.

Required fix: verify the full chain before any score, trust level or badge
data is returned. On failure, return a service error and emit a security
audit event; do not return a cached or partial score.

### P0 — Protect task content and execution history

The REST dispatch exposes task listings, individual task records, task
history and agent task history through GET routes without caller
authentication. Task payloads and results may contain private customer data,
credentials accidentally supplied by clients, or commercially sensitive work.

Required fix: keep passport discovery and explicitly public agent metadata
public, but require authenticated, authorized access for task payloads,
results, execution history and creator/worker history. Enforce ownership or
explicit sharing at the resource level. Add tests for anonymous, creator,
assigned worker and unrelated agent access.

### P0 — Make secure mode the production default

VAPApplication defaults VELORA_REQUIRE_SIGNATURES to 0. The executable
entry point refuses a non-loopback bind unless signature enforcement,
enrollment token, persistent database and TLS-termination acknowledgement
are configured. This is a useful guard, but it does not protect deployments
that construct VAPApplication / create_server() programmatically or embed
the app behind another runner.

Required fix: make insecure mode an explicit development-only choice.
Validate production configuration in one shared startup function used by
both the CLI entry point and embedded deployments. Fail closed when required
security settings are absent.

### P1 — Implement and test rate limiting

protocol/SECURITY.md requires per-sender rate limiting, but no rate-limit
enforcement was found in the reviewed REST dispatch/HTTP handler.

Required fix: add configurable limits for enrollment, message submission,
task publication, task claiming and public read endpoints. Apply limits at
a trusted proxy boundary and/or in the application; document proxy header trust.
Return a consistent 429 response and test bursts and spoofed identity headers.

### P1 — Align public trust claims with actual verifier diversity

The documented promotion thresholds require multiple independent verifiers.
The checked-in ledger entries currently show the same verifier identity for
the visible verified outcomes. Therefore those entries do not demonstrate the
documented verifier-diversity requirement.

Required fix: expose verifier count and confidence clearly; never label an
agent verified/trusted unless the exact documented thresholds are met. Add
tests proving repeated endorsements from one verifier cannot satisfy
independent-verifier thresholds. Review verifier independence and collusion
signals before treating identities as independent.

### P1 — Add pagination and response bounds

The reviewed task and agent list routes return full result sets. A growing
public registry/task board needs pagination, stable ordering and maximum page
sizes to avoid expensive unbounded responses.

Required fix: add cursor or page/limit parameters with conservative caps,
and test large registries and task histories.

### P1 — Harden deployment and operational observability

The HTTP server is a standard-library reference server. Public deployment
depends on a trusted TLS reverse proxy, persistent storage, secure secret
handling, backups and monitoring. The current code checks a TLS-termination
environment acknowledgement, not that TLS is actually configured correctly.

Required fix: provide a production deployment guide with a concrete
reverse-proxy example, firewall rules, secret rotation, SQLite backup/restore,
health checks, structured security events, and a documented upgrade path.
Do not expose the reference HTTP listener directly to the public internet.

## Recommended implementation order

1. Fail closed on ledger integrity errors in every reputation endpoint.
2. Add authentication and resource authorization to task/result/history reads.
3. Centralize secure production configuration and make signature enforcement
   mandatory for non-development deployments.
4. Add rate limits, pagination and bounded responses.
5. Add integration/security tests and a production deployment guide.
6. Re-run Python and TypeScript CI, then conduct an external security review
   before announcing the public registry as production-ready.

## Acceptance criteria

- A modified, truncated, reordered or invalid ledger never yields a public
  reputation score or trust badge.
- Anonymous callers can read only deliberately public passport/agent fields.
- Task payloads, results and histories are visible only to authorized parties.
- Production startup fails if signatures, enrollment secret, persistent
  storage or trusted TLS termination are not configured.
- Rate limits and pagination are covered by automated tests.
- Trust promotion requires the configured number of distinct eligible
  verifiers, not repeated votes from one identity.
- Python and TypeScript CI passes on the release candidate.

## Files reviewed

- README.md
- docs/PASSPORT.md
- protocol/SECURITY.md
- passport/passport.py
- passport/cli.py
- registry/badge.py
- registry/ledger.jsonl
- server/rest.py
- server/storage.py
- server/worker.py
- sdk/python/vap.py
- sdk/python/client.py
- examples/join.py
- tests/test_passport.py
