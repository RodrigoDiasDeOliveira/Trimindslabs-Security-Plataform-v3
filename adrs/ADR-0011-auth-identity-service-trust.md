# ADR-0011: Auth-to-Identity Service Trust

## Status

Accepted — implementation in progress.

## Context

The Auth service must obtain authoritative identity data from the Identity service without accessing the Identity database directly. The previous adapter contained demonstration users and credentials, which allowed the JWT issuer to operate independently of persisted identity data.

## Decision

Auth calls dedicated Identity internal endpoints over the service network.

The endpoints:

- are outside the public /api/v1 application surface;
- require a dedicated service credential;
- compare that credential in constant time;
- fail closed when the credential is absent or invalid;
- accept only tenant, username and password for credential verification;
- obtain identity ID, tenant, email, status and roles from Identity persistence;
- delegate MFA verification to Identity;
- never accept client-selected roles or identity IDs as authentication authority.

The service credential is supplied at runtime through environment/secret injection and must not be committed to source control.

This is an explicit transitional service-to-service trust mechanism. Production deployments must use private service transport with TLS. The credential mechanism can later be replaced by mTLS or workload identity without changing the domain port.

## Security requirements

- TSL_IDENTITY_SERVICE_TOKEN must be high entropy.
- The value must be injected through a secret manager.
- The internal endpoints must not be published through the public gateway.
- Service credentials and user passwords must never be logged.
- Authentication dependency failures fail closed.
- Identity remains authoritative for persisted roles, tenant and MFA state.

## Consequences

Auth no longer has a hardcoded demonstration identity provider and does not access the Identity database directly. JWT claims are now derived from the Identity service response.

The remaining end-to-end work is to prove the bootstrapped administrator can authenticate against the deployed services and to add adversarial integration coverage for wrong tenant, disabled/locked identity, invalid credentials, MFA failure/replay and service dependency failure.

## Scope

This ADR establishes the service trust boundary. It does not claim that the entire authentication flow is production-ready until end-to-end deployment evidence and adversarial tests are complete.
