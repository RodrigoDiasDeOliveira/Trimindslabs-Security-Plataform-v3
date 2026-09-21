package com.triminds.security.identity.domain.port.out;

import java.util.UUID;

/**
 * Persistence boundary for tenant provisioning.
 *
 * Tenant provisioning is a domain concern and must not depend on the
 * installation bootstrap lifecycle.
 */
public interface TenantRepositoryPort {
    UUID createTenant(String tenantKey, String tenantName);
}
