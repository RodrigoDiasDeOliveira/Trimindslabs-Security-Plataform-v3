# ADR-0010: Secure First-Tenant Bootstrap

## Status
Accepted — implementation in progress.

## Context
The service-boundary authorization model requires an authenticated tenant administrator for normal identity registration, but the system initially has no authenticated tenant administrator. A bootstrap exception is therefore required, but it must not become an unrestricted public registration path.

## Decision
The Identity Service provides a dedicated bootstrap operation with these invariants:

1. Bootstrap is disabled by default.
2. The bootstrap credential is supplied through runtime configuration, never hard-coded in source.
3. The credential is compared using constant-time comparison.
4. Bootstrap is allowed only while the bootstrap state is unconsumed and the identity store is empty.
5. Tenant identity is created by the bootstrap operation; it is not supplied as an existing security principal.
6. The first administrator receives exactly `ROLE_TENANT_ADMIN`; the request cannot select roles.
7. The tenant and first administrator are created in one transaction.
8. A database singleton records consumption and the resulting tenant/admin identifiers.
9. Subsequent bootstrap attempts are rejected.
10. The normal identity registration endpoint remains authenticated and tenant-scoped.

## Operational requirement
Production deployment must inject a high-entropy bootstrap credential through a secret-management mechanism and enable bootstrap only for the controlled initialization window. After successful bootstrap, the runtime bootstrap setting must be disabled and the secret rotated or removed.

## Boundary
This bootstrap establishes authoritative tenant and identity records in the Identity Service. The current Auth Service still contains a demonstration identity adapter, so end-to-end login against the newly bootstrapped identity remains a separate integration task.
