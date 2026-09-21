package com.triminds.security.access.domain.port.out;

import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.shared.domain.TenantId;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AccessRuleRepositoryPort {
    AccessRule save(AccessRule rule);
    Optional<AccessRule> findById(UUID id);
    List<AccessRule> findByTenantId(TenantId tenantId);
    void deleteById(UUID id);
}
