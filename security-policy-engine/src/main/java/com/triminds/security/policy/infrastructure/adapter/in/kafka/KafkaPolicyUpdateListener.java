package com.triminds.security.policy.infrastructure.adapter.in.kafka;

import com.triminds.security.policy.domain.port.in.EvaluatePolicyUseCase;
import com.triminds.security.shared.events.PolicyUpdatedEvent;
import com.triminds.security.shared.events.SecurityTopics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

/**
 * Kafka Event Listener for real-time PBAC cache invalidation.
 * Addresses Finding SEC-006 (CWE-613).
 */
@Component
public class KafkaPolicyUpdateListener {

    private static final Logger log = LoggerFactory.getLogger(KafkaPolicyUpdateListener.class);

    private final EvaluatePolicyUseCase evaluatePolicyUseCase;

    public KafkaPolicyUpdateListener(EvaluatePolicyUseCase evaluatePolicyUseCase) {
        this.evaluatePolicyUseCase = evaluatePolicyUseCase;
    }

    @KafkaListener(
            id = "policyUpdateListener",
            topics = SecurityTopics.POLICY_UPDATED,
            groupId = "${spring.kafka.consumer.group-id:policy-invalidation}"
    )
    public void onPolicyUpdated(PolicyUpdatedEvent event) {
        log.info("Received PolicyUpdatedEvent for tenant {}. Triggering distributed cache purge.", event.tenantId());
        evaluatePolicyUseCase.invalidateTenantDecisions(event.tenantId().toString());
    }
}
