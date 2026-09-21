package com.triminds.security.policy.domain.port.out;

import com.triminds.security.policy.domain.model.PolicyDecision;

import java.util.Optional;

public interface DecisionCachePort {
    Optional<PolicyDecision> get(String cacheKey);
    void put(String cacheKey, PolicyDecision decision, long ttlSeconds);
    void evictAllForTenant(String tenantId);
    void evict(String cacheKey);
}
