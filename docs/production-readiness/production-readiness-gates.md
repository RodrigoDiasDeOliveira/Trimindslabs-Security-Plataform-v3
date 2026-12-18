# security: define evidence-based production readiness gates

## Summary

Adds an evidence-based production-readiness gate for Security Platform V3. The repository describes a pre-production Zero Trust platform with implemented backend domains but a console that still contains demo/simulation components. This PR makes the release boundary explicit and prevents architecture claims from being treated as production evidence.

## Scope

- Define P0 release blockers for identity, token validation, tenant isolation, policy enforcement and audit integrity.
- Require negative and cross-tenant authorization tests, key-rotation/revocation tests, and audit-chain tamper tests.
- Separate backend evidence from simulated console capabilities.
- Require deployment evidence, secret/key management, migration/backup/restore checks and operational telemetry before production classification.
- Provide an evidence register template with status values VERIFIED, PARTIAL, NOT_MEASURED and NOT_APPLICABLE.

## Acceptance criteria

- No production-ready claim without linked CI, integration-test and deployed-runtime evidence.
- Demo UI paths are explicitly labeled and cannot satisfy backend release gates.
- Tenant isolation is tested at each service boundary, including missing/mismatched tenant claims.
- JWT/JWKS rotation, expiry, revocation and invalid-signature cases are tested.
- Audit integrity tests detect altered, missing and out-of-order events.
- Release decision records unresolved blockers and an accountable reviewer.

## Validation

Documentation-only change. Runtime security behavior is intentionally not changed by this PR. Follow-up implementation work must satisfy the gates with executable tests and deployment evidence.
