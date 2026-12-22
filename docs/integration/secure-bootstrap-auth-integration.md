# Secure Bootstrap → Identity → Auth Integration

## Purpose

This checklist defines the next integration boundary for the Triminds Security Platform.

The goal is to move from isolated service/adversarial verification toward one evidence-based authentication path spanning secure bootstrap, PostgreSQL-backed identity, the identity service boundary, and the Auth service.

> This document deliberately distinguishes what is already verified from what remains to be executed. It does not claim multi-service E2E coverage where the repository currently has only service-level or PostgreSQL integration coverage.

## 10-point integration path

- [x] **1. Secure bootstrap request**
  - Protected bootstrap endpoint is exposed at `POST /api/v1/bootstrap`.
  - Bootstrap requires the configured `X-TSL-Bootstrap-Secret`.

- [x] **2. Bootstrap credential validation**
  - Bootstrap rejects disabled/unconfigured bootstrap and invalid bootstrap credentials.
  - The secret comparison uses constant-time comparison.

- [x] **3. Tenant persistence**
  - The bootstrap flow creates the tenant in PostgreSQL inside the transactional bootstrap service.

- [x] **4. Administrative identity persistence**
  - The bootstrap flow creates the tenant administrator and consumes the bootstrap state transactionally.

- [x] **5. Argon2id credential storage**
  - The PostgreSQL integration verifies that the configured password is persisted as a non-plaintext Argon2id hash.
  - The real password encoder is exercised rather than a mocked encoder.

- [x] **6. Identity credential authentication**
  - The PostgreSQL integration authenticates the bootstrapped administrator through `IdentityAuthenticationService`.
  - The returned identity and tenant IDs are checked against the persisted bootstrap result.

- [x] **7. Identity service-boundary authorization**
  - Start the real HTTP boundary for `POST /internal/v1/authentication/verify`.
  - Verify that requests without the correct `X-TSL-Service-Token` are rejected.
  - Verify that a valid service token reaches the credential verification use case.

- [x] **8. Auth → Identity HTTP integration**
  - Exercise `DefaultIdentityVerificationAdapter` against the Identity HTTP boundary.
  - Verify request/response mapping and service-token propagation.
  - Verify the unavailable/unconfigured identity-service failure path.

- [x] **9. Auth JWT issuance**
  - Exercise `POST /auth/login` with the bootstrapped administrator through the Auth service.
  - Verify successful identity resolution followed by RS256 token issuance.
  - Verify JWT claims for tenant ID, identity ID, roles, issuer and key ID.

- [x] **10. Tenant-boundary enforcement**
  - Authenticate the same identity through a different tenant context.
  - Verify that Auth rejects the attempt with `TENANT_BOUNDARY_VIOLATION`.
  - This is the final boundary check before treating the bootstrap → identity → auth path as an integrated authentication flow.

## Evidence already available

The current main branch has green CI for the latest bootstrap integration change:

- Maven test job: passed.
- Frontend validation/build job: passed.
- Latest tested commit: `767f918fcca0d2f2363da172505d572cd9c07d41`.

The existing PostgreSQL integration is therefore retained as the foundation rather than replaced by a larger test suite.

## Scope discipline

This PR does **not**:

- add another large collection of unit/adversarial tests;
- change the current CI command from `mvn test`;
- implement refresh-token behavior;
- return a refresh-token value until a secure refresh flow is implemented;
- change authentication error semantics;
- claim full multi-process E2E coverage before the real service boundary is exercised.

The integration path is now covered with focused boundary tests; the next step is to validate the resulting CI run and only then consider a heavier multi-process environment if evidence shows it is necessary.
