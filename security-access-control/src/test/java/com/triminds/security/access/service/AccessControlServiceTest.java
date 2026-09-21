package com.triminds.security.access.service;

import com.triminds.security.access.application.service.AccessControlService;
import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.access.domain.port.out.AccessRuleRepositoryPort;
import com.triminds.security.access.domain.port.out.PolicyEventPublisherPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.events.PolicyUpdatedEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

class AccessControlServiceTest {

    private FakeAccessRuleRepository repository;
    private FakePolicyEventPublisher eventPublisher;
    private AccessControlService accessControlService;

    @BeforeEach
    void setUp() {
        repository = new FakeAccessRuleRepository();
        eventPublisher = new FakePolicyEventPublisher();
        accessControlService = new AccessControlService(repository, eventPublisher);
    }

    @Test
    @DisplayName("Creating an access rule persists to repository and broadcasts PolicyUpdatedEvent for cache invalidation")
    void testCreateRulePersistsAndPublishesKafkaEvent() {
        TenantId tenantId = TenantId.random();
        AccessRule rule = new AccessRule(
                UUID.randomUUID(),
                tenantId,
                "allow_billing_read",
                "/api/v1/billing/**",
                "READ",
                "ALLOW",
                SecurityRole.TENANT_ADMIN,
                "{}",
                Instant.now()
        );

        Result<AccessRule, String> result = accessControlService.createRule(rule, "admin@triminds.com");

        assertThat(result.isSuccess()).isTrue();
        assertThat(repository.findById(rule.getId())).isPresent();

        assertThat(eventPublisher.getEvents()).hasSize(1);
        PolicyUpdatedEvent event = eventPublisher.getEvents().get(0);
        assertThat(event.tenantId()).isEqualTo(tenantId.value());
        assertThat(event.action()).isEqualTo("CREATED");
        assertThat(event.ruleName()).isEqualTo("allow_billing_read");
    }

    @Test
    @DisplayName("Deleting an access rule removes it and broadcasts cache invalidation event")
    void testDeleteRuleRemovesAndPublishesKafkaEvent() {
        TenantId tenantId = TenantId.random();
        AccessRule rule = new AccessRule(
                UUID.randomUUID(),
                tenantId,
                "temp_rule",
                "/api/v1/temp",
                "EXECUTE",
                "ALLOW",
                SecurityRole.STANDARD_USER,
                "{}",
                Instant.now()
        );
        repository.save(rule);

        Result<Void, String> result = accessControlService.deleteRule(tenantId, rule.getId(), "operator@triminds.com");

        assertThat(result.isSuccess()).isTrue();
        assertThat(repository.findById(rule.getId())).isEmpty();

        assertThat(eventPublisher.getEvents()).hasSize(1);
        PolicyUpdatedEvent event = eventPublisher.getEvents().get(0);
        assertThat(event.tenantId()).isEqualTo(tenantId.value());
        assertThat(event.action()).isEqualTo("DELETED");
        assertThat(event.ruleName()).isEqualTo(rule.getId().toString());
    }

    @Test
    @DisplayName("Cross-tenant deletion attempt fails and does not delete rule or publish invalidation event")
    void testDeleteRuleTenantMismatchFails() {
        TenantId tenantA = TenantId.random();
        TenantId tenantB = TenantId.random();

        AccessRule ruleA = new AccessRule(
                UUID.randomUUID(),
                tenantA,
                "rule_a",
                "/api/v1/resource",
                "READ",
                "ALLOW",
                SecurityRole.STANDARD_USER,
                "{}",
                Instant.now()
        );
        repository.save(ruleA);

        // Tenant B attempts to delete Tenant A's rule
        Result<Void, String> result = accessControlService.deleteRule(tenantB, ruleA.getId(), "attacker");

        assertThat(result.isFailure()).isTrue();
        assertThat(result.getError().get()).contains("Rule not found for tenant");
        assertThat(repository.findById(ruleA.getId())).isPresent(); // Still exists!
        assertThat(eventPublisher.getEvents()).isEmpty(); // No event emitted
    }

    @Test
    @DisplayName("Listing rules strictly scopes results to the requested tenant")
    void testListRulesByTenantFiltersAccurately() {
        TenantId tenantA = TenantId.random();
        TenantId tenantB = TenantId.random();

        repository.save(new AccessRule(UUID.randomUUID(), tenantA, "rule_a1", "/*", "READ", "ALLOW", SecurityRole.STANDARD_USER, "{}", Instant.now()));
        repository.save(new AccessRule(UUID.randomUUID(), tenantA, "rule_a2", "/*", "WRITE", "ALLOW", SecurityRole.TENANT_ADMIN, "{}", Instant.now()));
        repository.save(new AccessRule(UUID.randomUUID(), tenantB, "rule_b1", "/*", "READ", "ALLOW", SecurityRole.STANDARD_USER, "{}", Instant.now()));

        List<AccessRule> tenantARules = accessControlService.listRulesByTenant(tenantA);
        assertThat(tenantARules).hasSize(2);
        assertThat(tenantARules).allMatch(r -> r.getTenantId().equals(tenantA));
    }

    // --- Fakes ---

    private static class FakeAccessRuleRepository implements AccessRuleRepositoryPort {
        private final Map<UUID, AccessRule> store = new ConcurrentHashMap<>();

        @Override
        public AccessRule save(AccessRule rule) {
            store.put(rule.getId(), rule);
            return rule;
        }

        @Override
        public Optional<AccessRule> findById(UUID id) {
            return Optional.ofNullable(store.get(id));
        }

        @Override
        public List<AccessRule> findByTenantId(TenantId tenantId) {
            return store.values().stream()
                    .filter(r -> r.getTenantId().equals(tenantId))
                    .collect(Collectors.toList());
        }

        @Override
        public void deleteById(UUID id) {
            store.remove(id);
        }
    }

    private static class FakePolicyEventPublisher implements PolicyEventPublisherPort {
        private final List<PolicyUpdatedEvent> events = new ArrayList<>();

        @Override
        public synchronized void publishPolicyUpdated(PolicyUpdatedEvent event) {
            events.add(event);
        }

        public synchronized List<PolicyUpdatedEvent> getEvents() {
            return new ArrayList<>(events);
        }
    }
}
