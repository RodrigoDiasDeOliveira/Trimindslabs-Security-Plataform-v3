package com.triminds.security.access.application.service;

import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.access.domain.port.in.ManageAccessRuleUseCase;
import com.triminds.security.access.domain.port.out.AccessRuleRepositoryPort;
import com.triminds.security.access.domain.port.out.PolicyEventPublisherPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.events.PolicyUpdatedEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Access Control Rule and Role Management Service.
 * Publishes Kafka events for distributed cache invalidation (SEC-006).
 */
@Service
public class AccessControlService implements ManageAccessRuleUseCase {

    private static final Logger log = LoggerFactory.getLogger(AccessControlService.class);

    private final AccessRuleRepositoryPort repositoryPort;
    private final PolicyEventPublisherPort eventPublisherPort;

    public AccessControlService(AccessRuleRepositoryPort repositoryPort, PolicyEventPublisherPort eventPublisherPort) {
        this.repositoryPort = repositoryPort;
        this.eventPublisherPort = eventPublisherPort;
    }

    @Override
    @Transactional
    public Result<AccessRule, String> createRule(AccessRule rule, String createdBy) {
        AccessRule saved = repositoryPort.save(rule);
        log.info("Created access rule {} for tenant {}", saved.getRuleName(), saved.getTenantId());

        // Publish event to invalidate OPA cached decisions across the cluster
        eventPublisherPort.publishPolicyUpdated(PolicyUpdatedEvent.of(
                saved.getTenantId().value(),
                "triminds.authz",
                saved.getRuleName(),
                "CREATED",
                createdBy
        ));

        return Result.success(saved);
    }

    @Override
    @Transactional
    public Result<Void, String> deleteRule(TenantId tenantId, UUID ruleId, String deletedBy) {
        Optional<AccessRule> existing = repositoryPort.findById(ruleId);
        if (existing.isEmpty() || !existing.get().getTenantId().equals(tenantId)) {
            return Result.failure("Rule not found for tenant " + tenantId);
        }

        repositoryPort.deleteById(ruleId);
        log.info("Deleted access rule {} for tenant {}", ruleId, tenantId);

        // Invalidate cache
        eventPublisherPort.publishPolicyUpdated(PolicyUpdatedEvent.of(
                tenantId.value(),
                "triminds.authz",
                ruleId.toString(),
                "DELETED",
                deletedBy
        ));

        return Result.success();
    }

    @Override
    @Transactional(readOnly = true)
    public List<AccessRule> listRulesByTenant(TenantId tenantId) {
        return repositoryPort.findByTenantId(tenantId);
    }
}
