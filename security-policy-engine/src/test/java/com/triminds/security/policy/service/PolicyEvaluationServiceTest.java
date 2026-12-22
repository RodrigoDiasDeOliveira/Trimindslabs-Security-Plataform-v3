package com.triminds.security.policy.service;

import com.triminds.security.policy.application.service.PolicyEvaluationService;
import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.out.DecisionCachePort;
import com.triminds.security.policy.domain.port.out.OpaClientPort;
import com.triminds.security.policy.infrastructure.adapter.out.opa.OpaHttpAdapter;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyEvaluationServiceTest {

    private FakeDecisionCache cache;
    private CountingOpaClient opaClient;
    private PolicyEvaluationService evaluationService;

    @BeforeEach
    void setUp() {
        cache = new FakeDecisionCache();
        opaClient = new CountingOpaClient();
        evaluationService = new PolicyEvaluationService(opaClient, cache);
        ReflectionTestUtils.setField(evaluationService, "cacheEnabled", true);
        ReflectionTestUtils.setField(evaluationService, "cacheTtlSeconds", 30L);
    }

    @Test
    @DisplayName("A cached low-risk allow is not reused for a high-risk evaluation")
    void testHighRiskContextDoesNotReuseLowRiskCacheEntry() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext lowRiskContext = createContext(tenantId, userId, Set.of(SecurityRole.STANDARD_USER), 20);
        EvaluationContext highRiskContext = createContext(tenantId, userId, Set.of(SecurityRole.STANDARD_USER), 85);

        assertThat(evaluationService.evaluate(lowRiskContext).getValue().orElseThrow().allowed()).isTrue();
        assertThat(evaluationService.evaluate(highRiskContext).getValue().orElseThrow().allowed()).isFalse();
        assertThat(opaClient.getQueryCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("A cached tenant-admin allow is not reused for a cross-tenant resource")
    void testCrossTenantContextDoesNotReuseTenantCacheEntry() {
        TenantId tenantId = TenantId.random();
        TenantId otherTenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext sameTenantContext = createContext(
                tenantId, userId, Set.of(SecurityRole.TENANT_ADMIN), 20, tenantId);
        EvaluationContext crossTenantContext = createContext(
                tenantId, userId, Set.of(SecurityRole.TENANT_ADMIN), 20, otherTenantId);

        assertThat(evaluationService.evaluate(sameTenantContext).getValue().orElseThrow().allowed()).isTrue();
        assertThat(evaluationService.evaluate(crossTenantContext).getValue().orElseThrow().allowed()).isFalse();
        assertThat(opaClient.getQueryCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("A cached decision is not reused when the evaluation roles change")
    void testRoleChangeDoesNotReuseCacheEntry() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext standardUserContext = createContext(
                tenantId, userId, Set.of(SecurityRole.STANDARD_USER), 20);
        EvaluationContext superAdminContext = createContext(
                tenantId, userId, Set.of(SecurityRole.SUPER_ADMIN), 20);

        evaluationService.evaluate(standardUserContext);
        evaluationService.evaluate(superAdminContext);

        assertThat(opaClient.getQueryCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("Cache miss queries OPA and stores result in cache for subsequent evaluations")
    void testCacheMissQueriesOpaAndCaches() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext ctx = createContext(tenantId, userId, Set.of(SecurityRole.STANDARD_USER), 15);

        // 1st call -> Cache miss -> Queries OPA
        Result<PolicyDecision, String> res1 = evaluationService.evaluate(ctx);
        assertThat(res1.isSuccess()).isTrue();
        assertThat(opaClient.getQueryCount()).isEqualTo(1);

        // 2nd call -> Cache hit -> Does not query OPA
        Result<PolicyDecision, String> res2 = evaluationService.evaluate(ctx);
        assertThat(res2.isSuccess()).isTrue();
        assertThat(opaClient.getQueryCount()).isEqualTo(1); // Count did not increase!
    }

    @Test
    @DisplayName("Tenant cache invalidation purges cached decisions for specified tenant (SEC-006)")
    void testTenantCacheInvalidation() {
        TenantId tenantA = TenantId.random();
        TenantId tenantB = TenantId.random();
        UserId userA = UserId.random();
        UserId userB = UserId.random();

        EvaluationContext ctxA = createContext(tenantA, userA, Set.of(SecurityRole.STANDARD_USER), 10);
        EvaluationContext ctxB = createContext(tenantB, userB, Set.of(SecurityRole.STANDARD_USER), 10);

        evaluationService.evaluate(ctxA);
        evaluationService.evaluate(ctxB);
        assertThat(opaClient.getQueryCount()).isEqualTo(2);

        // Invalidate tenant A
        evaluationService.invalidateTenantDecisions(tenantA.toString());

        // Context A should now query OPA again because cache was purged
        evaluationService.evaluate(ctxA);
        assertThat(opaClient.getQueryCount()).isEqualTo(3);

        // Context B should still be cached!
        evaluationService.evaluate(ctxB);
        assertThat(opaClient.getQueryCount()).isEqualTo(3);
    }

    @Test
    @DisplayName("OPA HTTP Adapter denies access when CARTA continuous risk score exceeds threshold (> 75)")
    void testOpaDeniesHighRiskScore() {
        OpaHttpAdapter opaHttpAdapter = new OpaHttpAdapter();
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();

        // SUPER_ADMIN role with high risk score (85 > 75)
        EvaluationContext highRiskCtx = createContext(tenantId, userId, Set.of(SecurityRole.SUPER_ADMIN), 85);

        Result<PolicyDecision, String> decisionResult = opaHttpAdapter.queryOpa(highRiskCtx);

        assertThat(decisionResult.isSuccess()).isTrue();
        PolicyDecision decision = decisionResult.getValue().get();
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reason()).contains("Excessive CARTA continuous risk score");
    }

    @Test
    @DisplayName("OPA HTTP Adapter denies cross-tenant access for TENANT_ADMIN")
    void testOpaDeniesCrossTenantAccess() {
        OpaHttpAdapter opaHttpAdapter = new OpaHttpAdapter();
        TenantId tenantA = TenantId.random();
        TenantId tenantB = TenantId.random(); // Different resource tenant
        UserId userId = UserId.random();

        EvaluationContext crossTenantCtx = new EvaluationContext(
                userId,
                tenantA,
                Set.of(SecurityRole.TENANT_ADMIN),
                "READ",
                "DOCUMENT",
                "doc-99",
                tenantB, // Cross-tenant target!
                "another-user",
                10,
                "10.0.0.1",
                Map.of()
        );

        Result<PolicyDecision, String> decisionResult = opaHttpAdapter.queryOpa(crossTenantCtx);

        assertThat(decisionResult.isSuccess()).isTrue();
        PolicyDecision decision = decisionResult.getValue().get();
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reason()).contains("Zero Trust default-deny");
    }

    private EvaluationContext createContext(TenantId tenantId, UserId userId, Set<SecurityRole> roles, int riskScore) {
        return createContext(tenantId, userId, roles, riskScore, tenantId);
    }

    private EvaluationContext createContext(
            TenantId tenantId,
            UserId userId,
            Set<SecurityRole> roles,
            int riskScore,
            TenantId resourceTenantId) {
        return new EvaluationContext(
                userId,
                tenantId,
                roles,
                "READ",
                "RECORD",
                "rec-1",
                resourceTenantId,
                userId.toString(),
                riskScore,
                "127.0.0.1",
                Map.of()
        );
    }

    // --- Fakes ---

    private static class FakeDecisionCache implements DecisionCachePort {
        private final Map<String, PolicyDecision> cache = new ConcurrentHashMap<>();

        @Override
        public Optional<PolicyDecision> get(String cacheKey) {
            return Optional.ofNullable(cache.get(cacheKey));
        }

        @Override
        public void put(String cacheKey, PolicyDecision decision, long ttlSeconds) {
            cache.put(cacheKey, decision);
        }

        @Override
        public void evict(String cacheKey) {
            cache.remove(cacheKey);
        }

        @Override
        public void evictAllForTenant(String tenantId) {
            cache.keySet().removeIf(k -> k.contains(":" + tenantId + ":"));
        }
    }

    private static class CountingOpaClient implements OpaClientPort {
        private final AtomicInteger queryCount = new AtomicInteger(0);

        @Override
        public Result<PolicyDecision, String> queryOpa(EvaluationContext context) {
            queryCount.incrementAndGet();
            if (context.clientRiskScore() > 75) {
                return Result.success(PolicyDecision.deny("Excessive risk", context.clientRiskScore()));
            }
            if (context.roles().contains(SecurityRole.TENANT_ADMIN)
                    && !context.tenantId().equals(context.resourceTenantId())) {
                return Result.success(PolicyDecision.deny("Cross-tenant resource", context.clientRiskScore()));
            }
            return Result.success(PolicyDecision.allow("OPA permit", context.clientRiskScore()));
        }

        public int getQueryCount() {
            return queryCount.get();
        }
    }
}
