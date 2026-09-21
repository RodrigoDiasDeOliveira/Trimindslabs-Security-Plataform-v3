package com.triminds.security.shared.events;

import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

/**
 * Event published when OPA PBAC policy or role binding is updated.
 * Triggers distributed Redis cache invalidation (CWE-613 / SEC-006).
 */
public record PolicyUpdatedEvent(
        UUID eventId,
        UUID tenantId,
        String policyPackage,
        String ruleName,
        String action, // CREATED, UPDATED, DELETED
        Instant timestamp,
        String triggeredBy
) implements Serializable {
    public static PolicyUpdatedEvent of(UUID tenantId, String policyPackage, String ruleName, String action, String user) {
        return new PolicyUpdatedEvent(UUID.randomUUID(), tenantId, policyPackage, ruleName, action, Instant.now(), user);
    }
}
