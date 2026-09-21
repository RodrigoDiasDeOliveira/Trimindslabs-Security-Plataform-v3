package com.triminds.security.identity.domain.port.out;

import java.util.UUID;

public interface TenantRepositoryPort {
    UUID createTenant(UUID organizationId, String tenantKey, String tenantName);
}
