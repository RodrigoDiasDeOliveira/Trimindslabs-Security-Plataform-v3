# ADR-0012: Installation, Organization and Optional Tenant Context

## Status

Accepted — refactor in progress.

## Context

The current V4 identity model treats a tenant as a prerequisite for the first user interaction. The login asks the operator to provide a Tenant UUID, and the first-organization registration creates a tenant immediately.

This couples the existence of the Security Platform installation to multi-tenancy. That is not valid for all supported deployment models.

TSL may be deployed:

- on-premise in a single organization's infrastructure;
- on a private VM or private cloud;
- as a cloud service serving one organization;
- as a multi-tenant SaaS platform;
- in a future managed deployment where one installation hosts multiple organizational contexts.

A local installation must not require the operator to know or enter a tenant identifier merely to authenticate.

## Decision

The platform distinguishes four concepts:

1. **Installation / Instance** — the running deployment of TSL and its operational configuration.
2. **Organization** — the entity operating or owning an installation.
3. **Tenant** — an optional isolation context used when one organization/installation needs multiple independently governed security domains.
4. **Identity** — a human or service principal authenticated within the installation and, when applicable, within a tenant.

The resulting conceptual hierarchy is:

```
Installation
    |
    +-- Organization
          |
          +-- Identity
          |
          +-- Tenant (optional)
                 |
                 +-- Identity
```

A single-organization installation must operate without exposing tenant selection to the user.

A multi-tenant installation may activate tenant context and use the existing tenant isolation controls.

## Security invariant

The optional nature of tenant context must never weaken authorization.

When a tenant context exists:

- tenant authority MUST come from a trusted authenticated context;
- request-body, query-string and client-controlled tenant identifiers MUST NOT establish authorization;
- downstream services MUST preserve the tenant isolation boundary;
- existing tenant-aware access-control, policy and audit mechanisms remain applicable.

When no tenant context exists, authorization is evaluated against the installation/organization context instead of inventing a user-supplied tenant.

## Authentication UX

The initial authentication flow MUST NOT require a Tenant UUID.

The user-facing flow is:

```
First access
  |
  +-- Configure installation
  |      +-- Organization
  |      +-- Administrator
  |
  +-- Sign in
         +-- Username / Email
         +-- Password
```

Tenant management, when enabled, belongs to administration rather than first access.

Tenant UUIDs remain technical identifiers. They may be displayed in administrative/diagnostic views, but are not normal login credentials.

## Deployment examples

### Single-organization / local

```
Installation
  |
  +-- Organization
       +-- Users
```

### Multi-tenant private deployment

```
Installation
  |
  +-- Organization
       +-- Tenant A
       |    +-- Users
       +-- Tenant B
            +-- Users
```

### SaaS

```
TSL Service
  |
  +-- Tenant A
  +-- Tenant B
  +-- Tenant C
```

The deployment model must not change the core security invariant; it changes only how the operational and tenant context is resolved.

## Consequences

### Positive

- Local/on-premise installations are not forced into a SaaS-style tenant UX.
- Tenant remains available as a strong isolation boundary when multitenancy is required.
- Cloud accounts and infrastructure can be modeled independently from tenant identity.
- The login flow no longer exposes an internal UUID as a user-facing prerequisite.

### Required follow-up

1. Introduce explicit installation/organization context in the domain.
2. Make tenant context optional at the authentication boundary.
3. Refactor identity persistence away from bootstrap-specific repository naming.
4. Define how tenant context is resolved for SaaS and multi-tenant deployments.
5. Preserve tenant isolation in access-control, policy and audit modules.
6. Replace frontend mock tenant selection with runtime organization/tenant context.
7. Add single-organization and multi-tenant integration tests.

## Non-goals

This ADR does not remove multitenancy, tenant isolation, or the existing tenant security boundary.

It also does not define cloud-account registration. Cloud/provider accounts are infrastructure resources that may later be associated with an organization or tenant.
