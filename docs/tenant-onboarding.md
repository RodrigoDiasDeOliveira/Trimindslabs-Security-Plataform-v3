# Tenant Onboarding

## Design

Tenant UUIDs are server-generated identifiers. They are not required as input for initial organization onboarding.

The platform now exposes an opt-in registration capability:

- `POST /api/v1/identity/registration`
- creates a tenant and its first `ROLE_TENANT_ADMIN` identity transactionally
- generates the tenant key server-side
- returns the generated tenant UUID for the subsequent authentication flow

The existing secure bootstrap remains separate and is still intended for controlled installation/bootstrap operations.

## Security boundary

Public registration is disabled by default:

`TSL_REGISTRATION_ENABLED=false`

Before enabling production registration, email ownership verification, abuse/rate controls beyond the gateway defaults, tenant lifecycle state management, and audit events must be completed.

The AI Studio Preview contains a separate preview-only adapter so the onboarding flow can be exercised without requiring a running Java backend. Preview credentials/tokens must never be treated as production authentication.

## User flow

```
Landing
  ├── Create organization / pre-register
  │      └── server provisions tenant context
  └── Sign in
         └── existing V4 authentication
```
