package com.triminds.security.access.application.service;

import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.access.domain.port.out.AccessRuleRepositoryPort;
import com.triminds.security.access.domain.port.out.PolicyEventPublisherPort;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AccessControlServiceTest {

    private AccessRuleRepositoryPort repository;
    private PolicyEventPublisherPort eventPublisher;
    private AccessControlService service;

    @BeforeEach
    void setUp() {
        repository = mock(AccessRuleRepositoryPort.class);
        eventPublisher = mock(PolicyEventPublisherPort.class);
        service = new AccessControlService(repository, eventPublisher);
    }

    @Test
    void createRulePersistsRuleAndPublishesPolicyInvalidation() {
        TenantId tenant = TenantId.random();
        AccessRule rule = rule(tenant, "read-orders");
        when(repository.save(rule)).thenReturn(rule);

        var result = service.createRule(rule, "security-admin");

        assertTrue(result.isSuccess());
        assertEquals(rule, result.orElseThrow());
        verify(repository).save(rule);
        verify(eventPublisher).publishPolicyUpdated(any());
        verifyNoMoreInteractions(repository, eventPublisher);
    }

    @Test
    void deleteRuleRejectsRuleOwnedByAnotherTenantAndDoesNotPublishEvent() {
        TenantId requestedTenant = TenantId.random();
        TenantId ownerTenant = TenantId.random();
        UUID ruleId = UUID.randomUUID();
        AccessRule rule = rule(ownerTenant, "cross-tenant-rule");

        when(repository.findById(ruleId)).thenReturn(Optional.of(rule));

        var result = service.deleteRule(requestedTenant, ruleId, "attacker");

        assertTrue(result.isFailure());
        assertTrue(result.getError().orElseThrow().contains("Rule not found for tenant"));
        verify(repository).findById(ruleId);
        verify(repository, never()).deleteById(any());
        verifyNoInteractions(eventPublisher);
    }

    @Test
    void deleteRuleRemovesOwnedRuleAndPublishesInvalidation() {
        TenantId tenant = TenantId.random();
        UUID ruleId = UUID.randomUUID();
        AccessRule rule = ruleWithId(ruleId, tenant, "delete-me");

        when(repository.findById(ruleId)).thenReturn(Optional.of(rule));

        var result = service.deleteRule(tenant, ruleId, "security-admin");

        assertTrue(result.isSuccess());
        verify(repository).findById(ruleId);
        verify(repository).deleteById(ruleId);
        verify(eventPublisher).publishPolicyUpdated(any());
    }

    @Test
    void listRulesByTenantDelegatesToTenantScopedRepositoryQuery() {
        TenantId tenant = TenantId.random();
        List<AccessRule> rules = List.of(rule(tenant, "rule-a"), rule(tenant, "rule-b"));
        when(repository.findByTenantId(tenant)).thenReturn(rules);

        assertEquals(rules, service.listRulesByTenant(tenant));
        verify(repository).findByTenantId(tenant);
        verifyNoInteractions(eventPublisher);
    }

    private static AccessRule rule(TenantId tenant, String name) {
        return ruleWithId(UUID.randomUUID(), tenant, name);
    }

    private static AccessRule ruleWithId(UUID id, TenantId tenant, String name) {
        return new AccessRule(
                id,
                tenant,
                name,
                "/orders/**",
                "READ",
                "ALLOW",
                SecurityRole.STANDARD_USER,
                "{}",
                Instant.parse("2026-01-01T00:00:00Z")
        );
    }
}
