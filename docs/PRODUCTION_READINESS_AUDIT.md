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

The first hardening patch is now present on this branch. The registry should
still NOT be called production-ready until the remaining deployment controls
are configured and CI/security review passes.

## Findings

### P0 — Verify the ledger before returning public reputation — FIXED ON BRANCH

In server/rest.py, VAPApplication._passport_response() loads
registry/ledger.jsonl and calculates trust_level_calculated and reputation
without first calling ledger.verify_chain().

The badge path in registry/badge.py does verify the chain and stops on an
integrity error. The passport API must enforce the same fail-closed rule.
Otherwise a tampered ledger could influence the public API's displayed
reputation even though badge generation rejects it.

Implemented: the passport API now verifies the full chain and returns 503
without reputation data if parsing or integrity validation fails. Regression
test added. A durable security audit event is still a follow-up.

### P0 — Protect task content and execution history — FIXED ON BRANCH

The REST dispatch exposes task listings, individual task records, task
history and agent task history through GET routes without caller
authentication. Task payloads and results may contain private customer data,
credentials accidentally supplied by clients, or commercially sensitive work.

Implemented: task list, detail, history and agent task-history GET routes
require signed, nonce-protected Ed25519 resource.read authorization. Lists are
scoped to the caller; detail/history require creator or assigned-worker
ownership; agent history is self-only. Regression tests cover anonymous,
owner, unrelated agent and replay attempts. Review all future read endpoints
against the same authorization policy.

### P0 — Make secure mode the production default — FIXED ON BRANCH

VAPApplication defaults VELORA_REQUIRE_SIGNATURES to 0. The executable
entry point refuses a non-loopback bind unless signature enforcement,
enrollment token, persistent database and TLS-termination acknowledgement
are configured. This is a useful guard, but it does not protect deployments
that construct VAPApplication / create_server() programmatically or embed
the app behind another runner.

Implemented: VAPApplication and the REST executable now default signature
enforcement to enabled. The local quickstart opts out explicitly for its
in-memory demo. The executable still refuses public binds without enrollment
secret, persistent storage and TLS-termination acknowledgement. Remaining:
provide a shared validated factory for third-party embedded deployments.

### P1 — Implement and test rate limiting — PARTIALLY FIXED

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

### P1 — Add pagination and response bounds — PARTIALLY FIXED

The reviewed task and agent list routes return full result sets. A growing
public registry/task board needs pagination, stable ordering and maximum page
sizes to avoid expensive unbounded responses.

Implemented: task and agent list routes accept limit/offset, default to 50
and cap at 100. Remaining: database-level filtering/pagination for agent
capability discovery and pagination for histories.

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

1. Provide a shared validated factory for third-party embedded deployments.
2. Add distributed rate limits at the trusted reverse proxy.
3. Complete database-level filtering and history pagination.
4. Add integration tests for rate limits, authorization and multi-instance use.
5. Re-run Python and TypeScript CI, then conduct an external security review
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
