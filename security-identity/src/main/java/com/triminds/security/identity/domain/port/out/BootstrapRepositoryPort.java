package com.triminds.security.identity.domain.port.out;

import java.util.Optional;
import java.util.UUID;

public interface BootstrapRepositoryPort {
    Optional<BootstrapState> lockState();
    boolean hasExistingIdentities();
    UUID createTenant(UUID organizationId, String tenantKey, String tenantName);
    void consume(UUID tenantId, UUID adminIdentityId);
    record BootstrapState(boolean consumed, UUID tenantId, UUID adminIdentityId) {}
}
