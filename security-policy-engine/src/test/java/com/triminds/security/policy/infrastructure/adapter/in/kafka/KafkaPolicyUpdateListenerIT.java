package com.triminds.security.policy.infrastructure.adapter.in.kafka;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.in.EvaluatePolicyUseCase;
import com.triminds.security.policy.domain.port.out.DecisionCachePort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.events.PolicyUpdatedEvent;
import com.triminds.security.shared.events.SecurityTopics;
import com.triminds.security.shared.domain.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.test.context.EmbeddedKafka;
import org.springframework.test.annotation.DirtiesContext;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@SpringBootTest(properties = {
        "spring.kafka.bootstrap-servers=${spring.embedded.kafka.brokers}",
        "spring.kafka.producer.value-serializer=org.springframework.kafka.support.serializer.JsonSerializer",
        "spring.data.redis.host=localhost",
        "spring.data.redis.port=6379",
        "triminds.policy.opa.url=embedded"
})
@EmbeddedKafka(partitions = 1, topics = { SecurityTopics.POLICY_UPDATED })
@Tag("integration")
@DirtiesContext
class KafkaPolicyUpdateListenerIT {

    static class RecordingEvaluatePolicyUseCase implements EvaluatePolicyUseCase {
        final CopyOnWriteArrayList<String> invalidatedTenants = new CopyOnWriteArrayList<>();

        @Override
        public Result<PolicyDecision, String> evaluate(EvaluationContext context) {
            return Result.success(PolicyDecision.allow("allowed in test", 0));
        }

        @Override
        public void invalidateTenantDecisions(String tenantId) {
            invalidatedTenants.add(tenantId);
        }
    }

    /**
     * Test-only cache adapter. The production module currently defines the port
     * but does not provide an infrastructure adapter; this test double allows
     * the application context to start without pretending a production cache exists.
     */
    static class InMemoryDecisionCache implements DecisionCachePort {
        private final Map<String, PolicyDecision> decisions = new ConcurrentHashMap<>();

        @Override
        public Optional<PolicyDecision> get(String cacheKey) {
            return Optional.ofNullable(decisions.get(cacheKey));
        }

        @Override
        public void put(String cacheKey, PolicyDecision decision, long ttlSeconds) {
            decisions.put(cacheKey, decision);
        }

        @Override
        public void evictAllForTenant(String tenantId) {
            decisions.keySet().removeIf(key -> key.contains(":" + tenantId + ":"));
        }

        @Override
        public void evict(String cacheKey) {
            decisions.remove(cacheKey);
        }
    }

    @TestConfiguration
    static class TestConfig {
        @Bean
        @Primary
        public RecordingEvaluatePolicyUseCase recordingEvaluatePolicyUseCase() {
            return new RecordingEvaluatePolicyUseCase();
        }

        @Bean
        public DecisionCachePort decisionCachePort() {
            return new InMemoryDecisionCache();
        }
    }

    @Autowired
    private RecordingEvaluatePolicyUseCase evaluatePolicyUseCase;

    @Autowired
    private KafkaTemplate<String, Object> kafkaTemplate;

    @Test
    @DisplayName("Kafka: PolicyUpdatedEvent consumed from Kafka triggers tenant decision cache invalidation")
    void testPolicyUpdatedEventTriggersCacheInvalidation() {
        TenantId tenantId = TenantId.random();
        PolicyUpdatedEvent event = PolicyUpdatedEvent.of(
                tenantId.value(),
                "triminds.authz",
                "default_rule",
                "UPDATED",
                "admin-user"
        );

        kafkaTemplate.send(SecurityTopics.POLICY_UPDATED, tenantId.toString(), event);

        await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            assertThat(evaluatePolicyUseCase.invalidatedTenants).contains(tenantId.toString());
        });
    }
}
