# ADR-0009: Service-Boundary Authorization and Tenant Authority

## Status

Accepted — implementation in progress.

## Context

TSL routes identity and access-management APIs through the security gateway, but the downstream services are independently addressable application boundaries. Relying only on gateway-derived headers or on request-body fields would leave the downstream service trusting caller-controlled tenant, actor, or role information.

The maturity assessment identified three concrete risks:

- identity registration accepted a client-supplied tenant and role set;
- MFA operations accepted an arbitrary identity identifier;
- access-control operations accepted tenant and actor identifiers from the request.

These are authorization-boundary problems, not merely input-validation problems.

## Decision

The Identity and Access-Control services validate the access token themselves as OAuth2 resource servers.

For privileged operations:

1. **Tenant identity comes from the validated JWT** (`tenant_id`).
2. **Caller identity comes from the validated JWT subject** (`sub`).
3. **Caller roles come from the validated JWT** (`roles`).
4. Request-body or query-string values cannot override these security attributes.
5. A caller may not grant a role whose precedence exceeds the caller's own highest role.
6. Non-super-admin access-control operations are restricted to the caller's tenant.
7. MFA enrollment and verification are bound to the authenticated identity.
8. Service endpoints deny unauthenticated requests; health/info endpoints remain public.

## Consequences

### Positive

- Cross-tenant authority is no longer derived from user input.
- Privilege escalation through self-selected roles is constrained at the API boundary.
- MFA IDOR-style access is closed for the affected endpoints.
- Downstream services retain an independent authentication boundary instead of implicitly trusting the gateway.

### Remaining work

- Secure first-tenant/first-admin bootstrap.
- Full administrative identity lifecycle.
- End-to-end adversarial integration tests.
- Structured `SecurityDecision` reason codes and actions.

## Revocation boundary

Token/session revocation follows the same authority model. `TENANT_ADMIN` is tenant-scoped and may revoke only the authenticated user's own token or sessions. `SECURITY_ADMIN` and `SUPER_ADMIN` are global administrative authorities in the current role model and may revoke other users/tokens. The Auth service does not infer a target tenant from client input.

The current identity adapter used by Auth is a demonstration adapter and does not expose a trustworthy cross-service target-identity lookup. Therefore TSL deliberately does not manufacture a target-tenant check from incomplete data. A future production identity-service lookup must return the authoritative target tenant before introducing tenant-scoped cross-user revocation.

## Security invariant

> The caller can request an operation, but cannot choose the security principal, tenant boundary, or authority used to authorize that operation.
