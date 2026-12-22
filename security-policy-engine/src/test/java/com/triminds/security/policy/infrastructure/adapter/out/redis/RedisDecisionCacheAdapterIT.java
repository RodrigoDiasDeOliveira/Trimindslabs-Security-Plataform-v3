package com.triminds.security.policy.infrastructure.adapter.out.redis;

import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.out.DecisionCachePort;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.test.EnabledIfDocker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = "spring.kafka.listener.auto-startup=false")
@Testcontainers
@Tag("integration")
@EnabledIfDocker
class RedisDecisionCacheAdapterIT {

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7-alpine")
            .withExposedPorts(6379);

    @DynamicPropertySource
    static void configureRedis(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired
    private DecisionCachePort decisionCache;

    @Autowired
    private StringRedisTemplate redisTemplate;

    @Test
    @DisplayName("Redis: policy decisions round-trip with the configured expiration")
    void testDecisionRoundTripUsesTtl() {
        TenantId tenantId = TenantId.random();
        PolicyDecision decision = PolicyDecision.allow("tenant owner", 10);
        String cacheKey = "decision:" + tenantId + ":round-trip";

        decisionCache.put(cacheKey, decision, 60);

        assertThat(decisionCache.get(cacheKey)).contains(decision);
        assertThat(redisTemplate.getExpire(cacheKey, TimeUnit.SECONDS)).isBetween(1L, 60L);
    }

    @Test
    @DisplayName("Redis: tenant invalidation removes only that tenant's cached decisions")
    void testTenantInvalidationPreservesOtherTenants() {
        TenantId tenantA = TenantId.random();
        TenantId tenantB = TenantId.random();
        String cacheKeyA = "decision:" + tenantA + ":first";
        String cacheKeyB = "decision:" + tenantB + ":second";
        PolicyDecision decision = PolicyDecision.allow("cached", 10);
        decisionCache.put(cacheKeyA, decision, 60);
        decisionCache.put(cacheKeyB, decision, 60);

        decisionCache.evictAllForTenant(tenantA.toString());

        assertThat(decisionCache.get(cacheKeyA)).isEmpty();
        assertThat(decisionCache.get(cacheKeyB)).contains(decision);
    }
}
