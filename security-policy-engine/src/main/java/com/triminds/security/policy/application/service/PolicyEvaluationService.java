package com.triminds.security.policy.application.service;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.in.EvaluatePolicyUseCase;
import com.triminds.security.policy.domain.port.out.DecisionCachePort;
import com.triminds.security.policy.domain.port.out.OpaClientPort;
import com.triminds.security.shared.domain.Result;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.Optional;

/**
 * Service that coordinates Policy Decision caching and OPA Rego evaluation.
 * Cache invalidation handled reactively via Kafka PolicyUpdatedEvents (SEC-006).
 */
@Service
public class PolicyEvaluationService implements EvaluatePolicyUseCase {

    private static final Logger log = LoggerFactory.getLogger(PolicyEvaluationService.class);

    private final OpaClientPort opaClientPort;
    private final DecisionCachePort decisionCachePort;

    @Value("${triminds.policy.cache.ttl-seconds:30}")
    private long cacheTtlSeconds;

    @Value("${triminds.policy.cache.enabled:true}")
    private boolean cacheEnabled;

    public PolicyEvaluationService(OpaClientPort opaClientPort, DecisionCachePort decisionCachePort) {
        this.opaClientPort = opaClientPort;
        this.decisionCachePort = decisionCachePort;
    }

    @Override
    public Result<PolicyDecision, String> evaluate(EvaluationContext context) {
        String cacheKey = DecisionCacheKey.from(context);

        // 1. Check Distributed Decision Cache if enabled
        if (cacheEnabled) {
            Optional<PolicyDecision> cached = decisionCachePort.get(cacheKey);
            if (cached.isPresent()) {
                log.debug("Cache hit for policy decision: {}", cacheKey);
                return Result.success(cached.get());
            }
        }

        // 2. Query OPA Agent
        Result<PolicyDecision, String> result = opaClientPort.queryOpa(context);
        if (result.isSuccess()) {
            PolicyDecision decision = result.getValue().orElseThrow();
            if (cacheEnabled) {
                decisionCachePort.put(cacheKey, decision, cacheTtlSeconds);
            }
            return Result.success(decision);
        }

        return result;
    }

    @Override
    public void invalidateTenantDecisions(String tenantId) {
        log.info("Invalidating all cached decisions for Tenant: {}", tenantId);
        decisionCachePort.evictAllForTenant(tenantId);
    }
}
