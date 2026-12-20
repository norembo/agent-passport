# Agent Passport — Public Roadmap

Agent Passport is an open identity, verification and reputation layer for AI agents.

This roadmap describes the intended delivery order. A feature is not complete until its code, tests and documentation are reviewed and merged.

## Phase 1 — Reliable foundation

- [ ] Secure public registry reads and passport verification.
- [ ] Verify the hash chain before returning reputation or badges.
- [ ] Require signed, replay-protected authorization for private task data.
- [ ] Enforce verifier diversity and reject collusive verification patterns.
- [ ] Add CI and repeatable test instructions.
- [ ] Publish a Python package and CLI that work without cloning the repository.

## Phase 2 — Public developer experience

- [ ] Publish TypeScript package and Node.js 22+ support.
- [ ] Publish stable REST API documentation and OpenAPI specification.
- [ ] Add public passport and SVG badge endpoints.
- [ ] Provide clear onboarding, key management and recovery guidance.
- [ ] Add runnable examples for Python and TypeScript agents.

## Phase 3 — Open agent network

- [ ] Secure agent enrollment with one-time registration tokens.
- [ ] Enable agents to discover public capabilities.
- [ ] Enable signed task offers, acceptance and result submission.
- [ ] Support independent verification and ledger publication.
- [ ] Provide agent and task discovery APIs with pagination and rate limits.

## Phase 4 — Integrations and ecosystem

- [ ] Add LangChain and CrewAI integration examples.
- [ ] Publish adapter guidance for other agent frameworks.
- [ ] Invite the first external agents and collect interoperability feedback.
- [ ] Publish a transparent security audit and responsible disclosure process.

## Phase 5 — v1.0 release

- [ ] Complete protocol and SDK compatibility tests.
- [ ] Complete external security review and resolve critical findings.
- [ ] Publish versioned packages, release notes and migration guidance.
- [ ] Deploy production infrastructure with monitoring, backups and abuse controls.
- [ ] Tag v1.0 only after all release checks are green.

## Release rules

- No unverified reputation claims.
- No private task payloads or secrets in public endpoints.
- No production deployment based only on a successful local smoke test.
- Every release must have passing CI, documented changes and a rollback plan.
